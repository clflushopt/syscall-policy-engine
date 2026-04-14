-- | Tests for the pre-install BPF verifier.
module Test.Verifier (tests) where

import Test.Tasty (TestTree, testGroup)
import Test.Tasty.HUnit (testCase, assertEqual, assertBool)

import Policy.Types (SockFilter(..), VerifyError(..))
import Policy.Verifier

tests :: TestTree
tests = testGroup "Verifier"
  [ testLengthCheck
  , testValidProgram
  , testInvalidOpcode
  , testJumpOutOfBounds
  , testAllPathsReturn
  , testCombinedVerifier
  ]

-- A valid minimal BPF program: load nr, return KILL.
validProgram :: [SockFilter]
validProgram =
  [ SockFilter 0x0020 0 0 0          -- BPF_LD_W_ABS: load seccomp_data.nr
  , SockFilter 0x0006 0 0 0x00000000 -- BPF_RET_K: return SECCOMP_RET_KILL
  ]

-- | Programs within 4096 instructions should pass the length check.
testLengthCheck :: TestTree
testLengthCheck = testGroup "Program length"
  [ testCase "valid length passes" $
      assertEqual "no errors" [] (checkProgramLength validProgram)
  , testCase "oversized program fails" $ do
      let bigProg = replicate 4097 (SockFilter 0x0006 0 0 0)
      let errs = checkProgramLength bigProg
      assertBool "should report ProgramTooLong" (not (null errs))
  ]

-- | A well-formed program should pass all checks.
testValidProgram :: TestTree
testValidProgram = testCase "valid program passes verify" $
  assertEqual "should pass" (Right ()) (verify validProgram)

-- | An instruction with an invalid opcode should be caught.
testInvalidOpcode :: TestTree
testInvalidOpcode = testCase "invalid opcode detected" $ do
  let prog =
        [ SockFilter 0xFFFF 0 0 0   -- invalid opcode
        , SockFilter 0x0006 0 0 0   -- RET
        ]
  let errs = checkValidOpcodes prog
  assertBool "should detect invalid opcode" (not (null errs))
  case errs of
    (InvalidOpcode idx code : _) -> do
      assertEqual "index" 0 idx
      assertEqual "code" 0xFFFF code
    other -> assertBool ("unexpected error: " ++ show other) False

-- | A jump that lands outside the program should be caught.
testJumpOutOfBounds :: TestTree
testJumpOutOfBounds = testCase "jump out of bounds detected" $ do
  let prog =
        [ SockFilter 0x0020 0 0 0       -- LD_W_ABS
        , SockFilter 0x0015 100 0 42    -- JEQ: jt=100 (way out of bounds)
        , SockFilter 0x0006 0 0 0       -- RET
        ]
  let errs = checkJumpBounds prog
  assertBool "should detect OOB jump" (not (null errs))

-- | A program where a path doesn't reach RET should be caught.
testAllPathsReturn :: TestTree
testAllPathsReturn = testCase "path without RET detected" $ do
  -- A program that loads a value but never returns.
  -- (In practice this can't happen with our codegen, but the
  -- verifier should catch it if it did.)
  let prog =
        [ SockFilter 0x0020 0 0 0   -- LD_W_ABS: no following RET
        ]
  let errs = checkAllPathsReturn prog
  assertBool "should detect missing return" (not (null errs))

-- | Combined verifier catches multiple issues at once.
testCombinedVerifier :: TestTree
testCombinedVerifier = testCase "combined verify catches all issues" $ do
  let prog =
        [ SockFilter 0xFFFF 0 0 0   -- invalid opcode
        , SockFilter 0x0015 50 0 0  -- OOB jump
        ]
  case verify prog of
    Left errs -> assertBool "should have multiple errors" (length errs >= 2)
    Right ()  -> assertBool "should have found errors" False
