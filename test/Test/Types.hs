{-# LANGUAGE DataKinds #-}

-- | Tests for the SockFilter Storable instance.
module Test.Types (tests) where

import Test.Tasty (TestTree, testGroup)
import Test.Tasty.HUnit (testCase, assertEqual)

import Foreign.Storable (sizeOf, alignment, peek, poke)
import Foreign.Marshal.Alloc (alloca)
import Foreign.Marshal.Array (withArray, peekArray)

import Policy.Types (SockFilter(..))

tests :: TestTree
tests = testGroup "SockFilter Storable"
  [ testSizeOf
  , testAlignment
  , testRoundTrip
  , testRoundTripMultiple
  , testFieldValues
  ]

testSizeOf :: TestTree
testSizeOf = testCase "sizeOf SockFilter == 8" $
  assertEqual "sizeOf" 8 (sizeOf (undefined :: SockFilter))

testAlignment :: TestTree
testAlignment = testCase "alignment SockFilter == 4" $
  assertEqual "alignment" 4 (alignment (undefined :: SockFilter))

testRoundTrip :: TestTree
testRoundTrip = testCase "poke then peek round-trips" $
  alloca $ \ptr -> do
    let sf = SockFilter 0x0020 3 5 0xDEADBEEF
    poke ptr sf
    sf' <- peek ptr
    assertEqual "round-trip" sf sf'

testRoundTripMultiple :: TestTree
testRoundTripMultiple = testCase "array round-trip (3 instructions)" $ do
  let insns =
        [ SockFilter 0x0020 0 0 0
        , SockFilter 0x0015 1 0 0x003E
        , SockFilter 0x0006 0 0 0x7FFF0000
        ]
  withArray insns $ \ptr -> do
    insns' <- peekArray 3 ptr
    assertEqual "array round-trip" insns insns'

testFieldValues :: TestTree
testFieldValues = testCase "individual field values preserved" $
  alloca $ \ptr -> do
    let sf = SockFilter
              { sfCode = 0x0015
              , sfJt   = 42
              , sfJf   = 99
              , sfK    = 0xCAFEBABE
              }
    poke ptr sf
    sf' <- peek ptr
    assertEqual "code" 0x0015 (sfCode sf')
    assertEqual "jt"   42     (sfJt sf')
    assertEqual "jf"   99     (sfJf sf')
    assertEqual "k"    0xCAFEBABE (sfK sf')
