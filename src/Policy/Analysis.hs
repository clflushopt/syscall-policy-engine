{-# LANGUAGE DataKinds #-}
{-# LANGUAGE KindSignatures #-}

-- | Semantic analysis passes over a 'Policy'.
--
-- These passes run before code generation to catch policy errors
-- at the Haskell level — with readable diagnostics — rather than
-- letting the kernel reject an invalid BPF program.
module Policy.Analysis
  ( -- * Conflict detection
    detectConflicts,

    -- * Coverage analysis
    checkCoverage,

    -- * Rule ordering
    orderRules,

    -- * Combined check
    analyzePolicy,
  )
where

import Data.List (sortOn)
import Data.Map (Map)
import Data.Map qualified as Map
import Policy.Types

-------------------------------------------------------------------------------
-- Conflict detection
-------------------------------------------------------------------------------

-- | All unordered pairs from a list.
pairs :: [a] -> [(a, a)]
pairs [] = []
pairs (x : xs) = map (x,) xs ++ pairs xs

-- | Check whether two argument constraint lists can both match the
-- same concrete syscall arguments.
constraintsOverlap :: [ArgConstraint] -> [ArgConstraint] -> Bool
constraintsOverlap cs1 cs2 =
  all (uncurry compatible) samePairs
  where
    samePairs = [(c1, c2) | c1 <- cs1, c2 <- cs2, sameIndex c1 c2]

    sameIndex :: ArgConstraint -> ArgConstraint -> Bool
    sameIndex (ArgEq i _) (ArgEq j _) = i == j
    sameIndex (ArgEq i _) (ArgNeq j _) = i == j
    sameIndex (ArgNeq i _) (ArgEq j _) = i == j
    sameIndex (ArgNeq i _) (ArgNeq j _) = i == j
    sameIndex ArgAny _ = False
    sameIndex _ ArgAny = False

    compatible :: ArgConstraint -> ArgConstraint -> Bool
    compatible ArgAny _ = True
    compatible _ ArgAny = True
    compatible (ArgEq _ v) (ArgEq _ w) = v == w
    compatible (ArgEq _ v) (ArgNeq _ w) = v /= w
    compatible (ArgNeq _ v) (ArgEq _ w) = v /= w
    compatible (ArgNeq _ _) (ArgNeq _ _) = True

-- | Detect conflicting rules: same syscall, overlapping constraints,
-- different actions.
detectConflicts :: Policy arch -> [PolicyError arch]
detectConflicts (Policy rules) =
  [ ConflictingRules r1 r2 "found conflicting rules"
    | (r1, r2) <- pairs rules,
      ruleSyscall r1 == ruleSyscall r2,
      ruleAction r1 /= ruleAction r2,
      constraintsOverlap (ruleArgFilters r1) (ruleArgFilters r2)
  ]

-------------------------------------------------------------------------------
-- Coverage analysis
-------------------------------------------------------------------------------

-- | Check that the policy has a catch-all deny rule.
-- A policy without one will fall through to SECCOMP_RET_ALLOW for
-- any unmatched syscall.
checkCoverage :: Policy arch -> [PolicyError arch]
checkCoverage (Policy rules)
  | any isCatchAll rules = []
  | otherwise = [NoCatchAll]
  where
    isCatchAll r = null (ruleArgFilters r) && isDeny (ruleAction r)

    isDeny Kill = True
    isDeny (Errno _) = True
    isDeny _ = False

-------------------------------------------------------------------------------
-- Rule ordering
-------------------------------------------------------------------------------

-- | Sort rules for optimal BPF evaluation order.
-- More-specific rules (more constraints) first, then by syscall frequency.
orderRules :: Policy arch -> Policy arch
orderRules (Policy rules) = Policy (sortOn ruleKey rules)
  where
    ruleKey r = (negate (length (ruleArgFilters r)), frequencyRank (ruleSyscall r))

    frequencyRank :: SyscallNr arch -> Int
    frequencyRank nr = Map.findWithDefault maxBound nr freqTable

    freqTable :: Map (SyscallNr arch) Int
    freqTable = Map.fromList $ zip hotSyscalls [0 ..]

    hotSyscalls =
      map
        SyscallNr
        [ 0, -- read
          1, -- write
          3, -- close
          5, -- fstat
          9, -- mmap
          10, -- mprotect
          11, -- munmap
          12, -- brk
          16, -- ioctl
          257 -- openat
        ]

-------------------------------------------------------------------------------
-- Combined analysis
-------------------------------------------------------------------------------

-- | Run all analysis passes. Returns errors and the reordered policy.
analyzePolicy :: Policy arch -> ([PolicyError arch], Policy arch)
analyzePolicy policy = (errors, orderedPolicy)
  where
    errors = detectConflicts policy ++ checkCoverage policy
    orderedPolicy = orderRules policy
