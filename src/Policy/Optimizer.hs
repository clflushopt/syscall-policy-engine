-- | BPF program optimiser.
--
-- These passes transform the symbolic '[BpfInsn]' list before
-- label resolution to reduce instruction count. This matters
-- because the kernel's classic BPF verifier has a hard 4096-instruction
-- limit — complex policies can approach it.
--
-- All passes must preserve program semantics: same input syscall →
-- same action.
module Policy.Optimizer
  ( -- * Individual passes
    eliminateDeadBranches,
    mergeTails,
    syscallFastPath,

    -- * Combined optimiser
    optimize,
  )
where

import Data.List (sortOn)
import Data.Map.Strict (Map)
import Data.Map.Strict qualified as Map
import Data.Set (Set)
import Data.Set qualified as Set
import Data.Word (Word32)
import Policy.Types

-- | Apply a rename map to jump targets in a single instruction.
rewriteLabels :: Map String String -> BpfInsn -> BpfInsn
rewriteLabels m insn = case insn of
  JeqK val t f -> JeqK val (rename t) (rename f)
  JneK val t f -> JneK val (rename t) (rename f)
  JgeK val t f -> JgeK val (rename t) (rename f)
  JsetK val t f -> JsetK val (rename t) (rename f)
  other -> other
  where
    rename lbl = Map.findWithDefault lbl lbl m

-------------------------------------------------------------------------------
-- Dead branch elimination
-------------------------------------------------------------------------------

-- | Eliminate unreachable instructions after RET, then merge tails.
eliminateDeadBranches :: [BpfInsn] -> [BpfInsn]
eliminateDeadBranches = dropUnreachable . mergeTails
  where
    dropUnreachable :: [BpfInsn] -> [BpfInsn]
    dropUnreachable []                    = []
    dropUnreachable (r@(RetK _) : rest)   = r : skipToLabel rest
    dropUnreachable (x : xs)              = x : dropUnreachable xs

    skipToLabel :: [BpfInsn] -> [BpfInsn]
    skipToLabel []                    = []
    skipToLabel (l@(InsLabel _) : xs) = l : dropUnreachable xs
    skipToLabel (_ : xs)              = skipToLabel xs

-------------------------------------------------------------------------------
-- Tail merging
-------------------------------------------------------------------------------

-- | Merge identical InsLabel + RetK tails. Multiple labels pointing
-- to the same return value share a single copy; duplicates are removed
-- and jump targets rewritten to the surviving label.
mergeTails :: [BpfInsn] -> [BpfInsn]
mergeTails insns = dropLosers (map applyRename insns)
  where
    labelRetPairs :: [(String, Word32)]
    labelRetPairs = [ (lbl, val)
                    | (InsLabel lbl, RetK val) <- zip insns (tail insns)
                    ]

    winnerFor :: Map Word32 String
    winnerFor = Map.fromListWith (\_ first -> first)
                  [ (val, lbl) | (lbl, val) <- labelRetPairs ]

    renameMap :: Map String String
    renameMap = Map.fromList
      [ (lbl, winner)
      | (lbl, val) <- labelRetPairs
      , let winner = winnerFor Map.! val
      , lbl /= winner
      ]

    applyRename :: BpfInsn -> BpfInsn
    applyRename = rewriteLabels renameMap

    loserLabels :: Set String
    loserLabels = Set.fromList (Map.keys renameMap)

    dropLosers :: [BpfInsn] -> [BpfInsn]
    dropLosers (InsLabel lbl : RetK _ : rest)
      | Set.member lbl loserLabels = dropLosers rest
    dropLosers (x : rest)          = x : dropLosers rest
    dropLosers []                  = []

-------------------------------------------------------------------------------
-- Syscall fast path
-------------------------------------------------------------------------------

-- | Reorder the syscall dispatch chain so frequently-called syscalls
-- are checked first.
syscallFastPath :: [BpfInsn] -> [BpfInsn]
syscallFastPath insns =
  before ++ sortedDispatch ++ after
  where
    (before, rest)         = break isDispatchLoad insns
    (dispatchChain, after) = span isDispatchInsn (drop 1 rest)

    isDispatchLoad (LdAbsW (Offset 0)) = True
    isDispatchLoad _                   = False

    isDispatchInsn (InsLabel _)   = True
    isDispatchInsn (JeqK _ _ _)   = True
    isDispatchInsn _              = False

    sortedDispatch :: [BpfInsn]
    sortedDispatch =
        LdAbsW (Offset 0)
      : concatMap (\(lbl, jeq) -> [InsLabel lbl, jeq]) sortedPairs
      where
        pairs' = [ (lbl, jeq)
                 | (InsLabel lbl, jeq@(JeqK _ _ _)) <-
                     zip dispatchChain (tail dispatchChain)
                 ]
        sortedPairs = sortOn (frequencyRank . jeqNr . snd) pairs'

    jeqNr (JeqK nr _ _) = nr
    jeqNr _              = maxBound

    frequencyRank :: Word32 -> Int
    frequencyRank nr = Map.findWithDefault maxBound nr freqTable

    freqTable :: Map Word32 Int
    freqTable = Map.fromList $ zip hotSyscalls [0 :: Int ..]
    hotSyscalls :: [Word32]
    hotSyscalls = [0, 1, 3, 5, 9, 10, 11, 12, 16, 257]

-------------------------------------------------------------------------------
-- Combined optimiser
-------------------------------------------------------------------------------

-- | Run all optimisation passes: reorder → eliminate dead branches → merge tails.
optimize :: [BpfInsn] -> [BpfInsn]
optimize = mergeTails . eliminateDeadBranches . syscallFastPath
