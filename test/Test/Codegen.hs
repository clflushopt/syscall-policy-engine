{-# LANGUAGE DataKinds #-}

-- | Tests for BPF code generation and assembly.
module Test.Codegen (tests) where

import Test.Tasty (TestTree, testGroup)
import Test.Tasty.HUnit (testCase, assertEqual, assertBool)

import Data.Word (Word32)

import Policy.Types
import Policy.Codegen
import qualified Policy.Syscall.X86_64 as X

tests :: TestTree
tests = testGroup "Codegen"
  [ compilationTests
  , argConstraintTests
  , assemblerTests
  ]

-------------------------------------------------------------------------------
-- Basic compilation (no arg filters)
-------------------------------------------------------------------------------

compilationTests :: TestTree
compilationTests = testGroup "Basic compilation"
  [ testActionToRet
  , testCompileMinimal
  , testCompileAllowDeny
  , testCompileEmitsArchCheck
  ]

testActionToRet :: TestTree
testActionToRet = testGroup "actionToRet"
  [ testCase "Allow"  $ assertEqual "" seccompRetAllow (actionToRet Allow)
  , testCase "Kill"   $ assertEqual "" seccompRetKill  (actionToRet Kill)
  , testCase "Errno 1"$ assertEqual "" (seccompRetErrno 1) (actionToRet (Errno 1))
  , testCase "Log"    $ assertEqual "" seccompRetLog   (actionToRet Log)
  , testCase "Notify" $ assertEqual "" seccompRetUserNotif (actionToRet Notify)
  ]

testCompileMinimal :: TestTree
testCompileMinimal = testCase "single-rule policy produces instructions" $ do
  let policy = Policy
        [ Rule X.sys_read [] Allow
        ]
  let insns = compile policy
  assertBool "should produce instructions" (not (null insns))

testCompileAllowDeny :: TestTree
testCompileAllowDeny = testCase "allow read + deny write" $ do
  let policy = Policy
        [ Rule X.sys_read  [] Allow
        , Rule X.sys_write [] (Errno 1)
        ]
  let insns = compile policy
  let hasRead  = any (matchesSyscallNr 0) insns
      hasWrite = any (matchesSyscallNr 1) insns
  assertBool "should check read(0)" hasRead
  assertBool "should check write(1)" hasWrite

testCompileEmitsArchCheck :: TestTree
testCompileEmitsArchCheck = testCase "arch check is first" $ do
  let policy = Policy [ Rule X.sys_read [] Allow ]
      insns = compile policy
  case insns of
    (LdAbsW (Offset 4) : _) -> return ()
    (LdAbsH (Offset 4) : _) -> return ()
    other -> assertBool ("expected arch load first, got: " ++ show (take 2 other)) False

matchesSyscallNr :: Word32 -> BpfInsn -> Bool
matchesSyscallNr nr (JeqK k _ _) = k == nr
matchesSyscallNr nr (JneK k _ _) = k == nr
matchesSyscallNr _  _            = False

-------------------------------------------------------------------------------
-- Argument constraints
-------------------------------------------------------------------------------

argConstraintTests :: TestTree
argConstraintTests = testGroup "Argument constraints"
  [ testArgEqEmitsLoad
  , testArgAnySkipped
  , testMultipleArgs
  ]

testArgEqEmitsLoad :: TestTree
testArgEqEmitsLoad = testCase "ArgEq emits argument load + compare" $ do
  let policy = Policy
        [ Rule X.sys_openat [ArgEq 1 42] Allow
        ]
  let insns = compile policy
  let hasArgLoad = any (isLoadAt 24) insns
  assertBool "should load args[1] at offset 24" hasArgLoad

testArgAnySkipped :: TestTree
testArgAnySkipped = testCase "ArgAny generates no constraints" $ do
  let policyWithAny = Policy
        [ Rule X.sys_read [ArgAny] Allow
        ]
      policyWithout = Policy
        [ Rule X.sys_read [] Allow
        ]
  let insnsAny = compile policyWithAny
      insnsNone = compile policyWithout
  assertEqual "ArgAny should be equivalent to no constraints"
    (length insnsNone) (length insnsAny)

testMultipleArgs :: TestTree
testMultipleArgs = testCase "multiple ArgEq constraints" $ do
  let policy = Policy
        [ Rule X.sys_openat [ArgEq 0 100, ArgEq 1 200] Allow
        ]
  let insns = compile policy
  let hasArg0 = any (isLoadAt 16) insns
      hasArg1 = any (isLoadAt 24) insns
  assertBool "should load args[0]" hasArg0
  assertBool "should load args[1]" hasArg1

isLoadAt :: Word32 -> BpfInsn -> Bool
isLoadAt off (LdAbsW (Offset o)) = o == off
isLoadAt off (LdAbsH (Offset o)) = o == off
isLoadAt _   _                   = False

-------------------------------------------------------------------------------
-- Two-pass assembler
-------------------------------------------------------------------------------

assemblerTests :: TestTree
assemblerTests = testGroup "Assembler"
  [ testAssembleMinimal
  , testAssembleDropsLabels
  , testAssembleJumpOffsets
  , testAssembleRetValues
  ]

testAssembleMinimal :: TestTree
testAssembleMinimal = testCase "single RET assembles to one instruction" $ do
  let insns = [RetK seccompRetKill]
  case assemble insns of
    Left err -> assertBool ("unexpected error: " ++ show err) False
    Right sfs -> assertEqual "one instruction" 1 (length sfs)

testAssembleDropsLabels :: TestTree
testAssembleDropsLabels = testCase "labels are dropped from output" $ do
  let insns =
        [ InsLabel "start"
        , RetK seccompRetAllow
        ]
  case assemble insns of
    Left err -> assertBool ("unexpected error: " ++ show err) False
    Right sfs -> assertEqual "one instruction (label dropped)" 1 (length sfs)

testAssembleJumpOffsets :: TestTree
testAssembleJumpOffsets = testCase "jump offsets are correct" $ do
  let insns =
        [ LdAbsW (Offset 0)
        , JeqK 42 "match" "nomatch"
        , InsLabel "nomatch"
        , RetK seccompRetKill
        , InsLabel "match"
        , RetK seccompRetAllow
        ]
  case assemble insns of
    Left err -> assertBool ("unexpected error: " ++ show err) False
    Right sfs -> do
      assertEqual "should have 4 instructions" 4 (length sfs)
      let jeq = sfs !! 1
      assertEqual "jt offset (to match)" 1 (sfJt jeq)
      assertEqual "jf offset (to nomatch)" 0 (sfJf jeq)

testAssembleRetValues :: TestTree
testAssembleRetValues = testCase "RET values are preserved" $ do
  let insns = [RetK seccompRetAllow]
  case assemble insns of
    Left err -> assertBool ("unexpected error: " ++ show err) False
    Right [sf] -> do
      assertEqual "code" 0x0006 (sfCode sf)
      assertEqual "k" seccompRetAllow (sfK sf)
    Right sfs -> assertBool ("expected 1 instruction, got " ++ show (length sfs)) False
