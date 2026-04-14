{-# LANGUAGE DataKinds #-}

-- | Tests for semantic analysis passes.
module Test.Analysis (tests) where

import Test.Tasty (TestTree, testGroup)
import Test.Tasty.HUnit (testCase, assertEqual, assertBool)

import Policy.Types
import Policy.Analysis
import qualified Policy.Syscall.X86_64 as X

tests :: TestTree
tests = testGroup "Analysis"
  [ conflictTests
  , coverageTests
  , orderingTests
  ]

-------------------------------------------------------------------------------
-- Conflict detection
-------------------------------------------------------------------------------

conflictTests :: TestTree
conflictTests = testGroup "Conflict detection"
  [ testNoConflicts
  , testObviousConflict
  , testDifferentSyscallsNoConflict
  , testSameActionNoConflict
  ]

testNoConflicts :: TestTree
testNoConflicts = testCase "no conflicts in simple policy" $ do
  let policy = Policy
        [ Rule X.sys_read  [] Allow
        , Rule X.sys_write [] Allow
        ]
  assertEqual "no conflicts" [] (detectConflicts policy)

testObviousConflict :: TestTree
testObviousConflict = testCase "same syscall, different actions = conflict" $ do
  let policy = Policy
        [ Rule X.sys_read [] Allow
        , Rule X.sys_read [] Kill
        ]
  let conflicts = detectConflicts policy
  assertBool "should detect conflict" (not (null conflicts))

testDifferentSyscallsNoConflict :: TestTree
testDifferentSyscallsNoConflict = testCase "different syscalls never conflict" $ do
  let policy = Policy
        [ Rule X.sys_read  [] Allow
        , Rule X.sys_write [] Kill
        ]
  assertEqual "no conflicts" [] (detectConflicts policy)

testSameActionNoConflict :: TestTree
testSameActionNoConflict = testCase "same syscall, same action = no conflict" $ do
  let policy = Policy
        [ Rule X.sys_read [ArgEq 0 1] Allow
        , Rule X.sys_read [ArgEq 0 2] Allow
        ]
  assertEqual "no conflicts (same action)" [] (detectConflicts policy)

-------------------------------------------------------------------------------
-- Coverage analysis
-------------------------------------------------------------------------------

coverageTests :: TestTree
coverageTests = testGroup "Coverage analysis"
  [ testNoCatchAll
  , testHasCatchAll
  ]

testNoCatchAll :: TestTree
testNoCatchAll = testCase "warns when no catch-all rule" $ do
  let policy = Policy
        [ Rule X.sys_read  [] Allow
        , Rule X.sys_write [] Allow
        ] :: Policy 'X86_64
  let warnings = checkCoverage policy
  assertBool "should warn about missing catch-all" (not (null warnings))

testHasCatchAll :: TestTree
testHasCatchAll = testCase "no warning with catch-all deny" $ do
  let policy = Policy
        [ Rule X.sys_read  [] Allow
        , Rule (SyscallNr 0) [] Kill
        ] :: Policy 'X86_64
  let warnings = checkCoverage policy
  assertEqual "no warnings" [] warnings

-------------------------------------------------------------------------------
-- Rule ordering
-------------------------------------------------------------------------------

orderingTests :: TestTree
orderingTests = testGroup "Rule ordering"
  [ testSpecificFirst
  , testFrequentFirst
  ]

testSpecificFirst :: TestTree
testSpecificFirst = testCase "more-specific rules ordered first" $ do
  let r1 = Rule X.sys_read [] Allow
      r2 = Rule X.sys_read [ArgEq 0 42, ArgEq 1 99] Allow
      policy = Policy [r1, r2] :: Policy 'X86_64
      Policy ordered = orderRules policy
  case ordered of
    (first : _) ->
      assertBool "specific rule should come first"
        (length (ruleArgFilters first) >= 2)
    [] -> assertBool "should not be empty" False

testFrequentFirst :: TestTree
testFrequentFirst = testCase "frequent syscalls ordered before rare ones" $ do
  let rRare    = Rule X.sys_seccomp [] Allow
      rCommon  = Rule X.sys_read    [] Allow
      policy = Policy [rRare, rCommon] :: Policy 'X86_64
      Policy ordered = orderRules policy
  case ordered of
    (first : _) ->
      assertEqual "read should come first"
        (unSyscallNr X.sys_read) (unSyscallNr (ruleSyscall first))
    [] -> assertBool "should not be empty" False
