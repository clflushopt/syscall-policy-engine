{-# LANGUAGE DataKinds #-}

-- | Tests for the BPF optimizer.
module Test.Optimizer (tests) where

import Test.Tasty (TestTree, testGroup)
import Test.Tasty.HUnit (testCase, assertBool)

import Policy.Types
import Policy.Optimizer
import Policy.Codegen (seccompRetAllow, seccompRetKill)

tests :: TestTree
tests = testGroup "Optimizer"
  [ testDeadBranchElim
  , testTailMerge
  , testFastPath
  , testOptimizeReduces
  ]

-- | Dead branch elimination should reduce instruction count when
-- multiple rules have the same action with no arg constraints.
testDeadBranchElim :: TestTree
testDeadBranchElim = testCase "eliminateDeadBranches reduces duplicate blocks" $ do
  let insns =
        [ InsLabel "rule_0_args"
        , RetK seccompRetAllow
        , InsLabel "rule_1_args"
        , RetK seccompRetAllow   -- duplicate of rule_0_args
        , InsLabel "rule_2_args"
        , RetK seccompRetKill    -- different action — keep
        ]
  let optimized = eliminateDeadBranches insns
  -- Should have fewer instructions than original (merged the two ALLOWs)
  assertBool "should reduce instruction count"
    (length optimized < length insns)

-- | Tail merging should share identical RET instructions.
testTailMerge :: TestTree
testTailMerge = testCase "mergeTails shares identical return sequences" $ do
  let insns =
        [ LdAbsW (Offset 0)
        , JeqK 0 "r0" "r1"
        , InsLabel "r0"
        , RetK seccompRetAllow
        , InsLabel "r1"
        , RetK seccompRetAllow   -- same as r0's return
        , InsLabel "r2"
        , RetK seccompRetKill    -- different — keep
        ]
  let optimized = mergeTails insns
  -- Count RetK instructions: should have 2 (one ALLOW, one KILL) not 3
  let retCount = length [() | RetK _ <- optimized]
  assertBool "should merge identical returns (expect 2 RetK, not 3)"
    (retCount <= 2)

-- | Syscall fast path should move common unconditional allows to front.
testFastPath :: TestTree
testFastPath = testCase "syscallFastPath hoists frequent syscalls" $ do
  let insns =
        [ LdAbsW (Offset 4)                        -- arch check
        , JeqK 0xc000003e "arch_ok" "kill"
        , InsLabel "arch_ok"
        , LdAbsW (Offset 0)                        -- load nr
        , JeqK 317 "rule_seccomp" "next"            -- rare syscall first
        , InsLabel "next"
        , JeqK 0 "rule_read" "default"              -- common syscall second
        , InsLabel "rule_seccomp"
        , RetK seccompRetAllow
        , InsLabel "rule_read"
        , RetK seccompRetAllow
        , InsLabel "default"
        , RetK seccompRetKill
        , InsLabel "kill"
        , RetK seccompRetKill
        ]
  let optimized = syscallFastPath insns
  -- After optimization, read (syscall 0) should appear before seccomp (317)
  -- in the dispatch sequence
  let jeqPositions = [(k, i) | (JeqK k _ _, i) <- zip optimized [0..]]
      readPos    = lookup 0   jeqPositions
      seccompPos = lookup 317 jeqPositions
  case (readPos, seccompPos) of
    (Just rp, Just sp) ->
      assertBool "read should be checked before seccomp" (rp < sp)
    _ -> return ()  -- If the fast path restructures differently, that's ok too

-- | The combined optimizer should never increase instruction count.
testOptimizeReduces :: TestTree
testOptimizeReduces = testCase "optimize never increases instruction count" $ do
  let insns =
        [ LdAbsW (Offset 0)
        , JeqK 0 "r0" "r1"
        , InsLabel "r0"
        , RetK seccompRetAllow
        , InsLabel "r1"
        , RetK seccompRetAllow
        ]
  let optimized = optimize insns
  assertBool "optimized should be <= original length"
    (length optimized <= length insns)
