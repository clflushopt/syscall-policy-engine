-- | Pre-install BPF program verifier.
--
-- Before handing a '[SockFilter]' program to the kernel, verify
-- the same properties the kernel will check. Failing early with
-- a readable Haskell diagnostic is much better than getting
-- @EINVAL@ from @prctl(2)@.
--
-- All functions in this module are pure — they take a '[SockFilter]'
-- and return either success or a list of 'VerifyError' values.
-- They should run in microseconds.
module Policy.Verifier
  ( -- * Individual checks
    checkTermination
  , checkAllPathsReturn
  , checkValidOpcodes
  , checkJumpBounds
  , checkProgramLength
    -- * Combined verifier
  , verify
  ) where

import Data.Bits ((.&.))
import Data.Set (Set)
import qualified Data.Set as Set
import Data.Word (Word16)
import Policy.Types (SockFilter(..), VerifyError(..))

-- | Maximum BPF program length allowed by the kernel.
maxBpfInsns :: Int
maxBpfInsns = 4096

-- | Valid opcodes for seccomp BPF classic.
validOpcodeSet :: Set Word16
validOpcodeSet = Set.fromList
  [ 0x0020  -- BPF_LD  | BPF_W   | BPF_ABS
  , 0x0028  -- BPF_LD  | BPF_H   | BPF_ABS
  , 0x0015  -- BPF_JMP | BPF_JEQ | BPF_K
  , 0x0025  -- BPF_JMP | BPF_JGT | BPF_K
  , 0x0035  -- BPF_JMP | BPF_JGE | BPF_K
  , 0x0045  -- BPF_JMP | BPF_JSET| BPF_K
  , 0x0005  -- BPF_JMP | BPF_JA
  , 0x0006  -- BPF_RET | BPF_K
  , 0x0054  -- BPF_ALU | BPF_AND | BPF_K
  , 0x0007  -- BPF_MISC| BPF_TAX
  , 0x0001  -- BPF_LDX | BPF_W   | BPF_IMM
  ]

-------------------------------------------------------------------------------
-- Program length
-------------------------------------------------------------------------------

-- The simplest check. Guard against the kernel's hard limit.
-- We use a list comprehension that either produces one error or nothing.

checkProgramLength :: [SockFilter] -> [VerifyError]
checkProgramLength insns
  | len > maxBpfInsns = [ProgramTooLong len]
  | otherwise         = []
  where len = length insns

-------------------------------------------------------------------------------
-- Valid opcodes
-------------------------------------------------------------------------------

-- Walk the indexed list, collecting errors for any opcode not in
-- our valid set. The pattern is: zip with indices, filter for bad
-- ones, convert to errors. A list comprehension does all three.

checkValidOpcodes :: [SockFilter] -> [VerifyError]
checkValidOpcodes insns =
  [ InvalidOpcode i (sfCode sf)
  | (i, sf) <- zip [0..] insns
  , not (Set.member (sfCode sf) validOpcodeSet)
  ]

-------------------------------------------------------------------------------
-- Jump bounds
-------------------------------------------------------------------------------

-- BPF_JMP class: the low 3 bits of the opcode are 0x05.
-- Conditional jumps (JEQ, JGT, JGE, JSET) use jt/jf as offsets.
-- Unconditional jump (JA, code == 0x0005) uses k as the offset.
--
-- For conditional jumps, both targets must be in bounds:
--   target = current_index + 1 + offset
--
-- We check each jump instruction and collect all violations.
-- concatMap lets each instruction produce zero or more errors.

checkJumpBounds :: [SockFilter] -> [VerifyError]
checkJumpBounds insns = concatMap checkOne (zip [0..] insns)
  where
    len = length insns

    checkOne :: (Int, SockFilter) -> [VerifyError]
    checkOne (i, sf)
      | not (isJump sf) = []                           -- not a jump, skip
      | sfCode sf == 0x0005 =                          -- JA: unconditional
          let target = i + 1 + fromIntegral (sfK sf)
          in  [JumpOutOfBounds i target len | target >= len]
      | otherwise =                                    -- conditional: check jt and jf
          let targetT = i + 1 + fromIntegral (sfJt sf)
              targetF = i + 1 + fromIntegral (sfJf sf)
          in  [JumpOutOfBounds i targetT len | targetT >= len]
           ++ [JumpOutOfBounds i targetF len | targetF >= len]

    isJump sf = (sfCode sf .&. 0x07) == 0x05

-------------------------------------------------------------------------------
-- Termination (DAG check)
-------------------------------------------------------------------------------

-- BPF jumps are forward-only by design. A backward jump means a
-- bug in the assembler — and the kernel will reject it.
--
-- For conditional jumps, jt and jf are unsigned offsets added to
-- (current + 1), so they're always forward. The only way to get a
-- back-edge is if the assembler emitted a JA with an offset that
-- wraps or if there's some other bug. We check that every jump
-- target is strictly greater than the current index.
--
-- In practice this is redundant with checkJumpBounds for correct
-- programs, but it catches a different class of bug (loops vs OOB).

checkTermination :: [SockFilter] -> [VerifyError]
checkTermination insns = concatMap checkOne (zip [0..] insns)
  where
    checkOne :: (Int, SockFilter) -> [VerifyError]
    checkOne (i, sf)
      | not (isJump sf) = []
      | sfCode sf == 0x0005 =                          -- JA
          let target = i + 1 + fromIntegral (sfK sf)
          in  [BackEdge i target | target <= i]
      | otherwise =                                    -- conditional
          let targetT = i + 1 + fromIntegral (sfJt sf)
              targetF = i + 1 + fromIntegral (sfJf sf)
          in  [BackEdge i targetT | targetT <= i]
           ++ [BackEdge i targetF | targetF <= i]

    isJump sf = (sfCode sf .&. 0x07) == 0x05

-------------------------------------------------------------------------------
-- All paths return
-------------------------------------------------------------------------------

-- This is the most interesting check. We need to prove that every
-- execution path from instruction 0 reaches a RET.
--
-- Model the program as a graph:
--   - RET (0x0006): terminal node, no successors
--   - JA  (0x0005): one successor at (i + 1 + k)
--   - Conditional jump: two successors at (i + 1 + jt) and (i + 1 + jf)
--   - Everything else: one successor at (i + 1) — fall through
--
-- DFS from 0. If we reach an index >= len without it being a RET,
-- that's a path that doesn't return.
--
-- We track visited nodes to avoid infinite loops (which shouldn't
-- exist if checkTermination passes, but defensive programming).

checkAllPathsReturn :: [SockFilter] -> [VerifyError]
checkAllPathsReturn insns
  | null insns = [NoReturn 0]
  | otherwise  = dfs Set.empty 0
  where
    len = length insns
    arr = zip [0..] insns  -- could use an array for O(1) lookup,
                           -- but for 4096 insns a list is fine

    -- Look up instruction at index i.  O(n) but n <= 4096.
    insnAt :: Int -> Maybe SockFilter
    insnAt i = lookup i arr

    dfs :: Set Int -> Int -> [VerifyError]
    dfs visited i
      | i >= len              = [NoReturn (i - 1)]  -- fell off the end
      | Set.member i visited  = []                   -- already checked this path
      | otherwise             =
          let sf        = case insnAt i of
                            Just x  -> x
                            Nothing -> error "unreachable: i < len"
              visited'  = Set.insert i visited
              code      = sfCode sf
          in if code == 0x0006                       -- RET: this path terminates
             then []
             else if code == 0x0005                  -- JA: unconditional jump
             then dfs visited' (i + 1 + fromIntegral (sfK sf))
             else if (code .&. 0x07) == 0x05         -- conditional jump
             then let targetT = i + 1 + fromIntegral (sfJt sf)
                      targetF = i + 1 + fromIntegral (sfJf sf)
                  in  dfs visited' targetT
                   ++ dfs (Set.insert targetT visited') targetF
             else dfs visited' (i + 1)               -- fall through

-------------------------------------------------------------------------------
-- Combined verifier
-------------------------------------------------------------------------------

-- Run all checks, collect all errors. If any exist, return Left.
-- The order doesn't matter semantically, but we put the cheap
-- checks first.

verify :: [SockFilter] -> Either [VerifyError] ()
verify insns =
  case errors of
    [] -> Right ()
    es -> Left es
  where
    errors = checkProgramLength insns
          ++ checkValidOpcodes insns
          ++ checkJumpBounds insns
          ++ checkTermination insns
          ++ checkAllPathsReturn insns
