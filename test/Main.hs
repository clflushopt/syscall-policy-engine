module Main (main) where

import Test.Tasty (defaultMain, testGroup)
import qualified Test.Types
import qualified Test.Codegen
import qualified Test.Verifier
import qualified Test.Analysis
import qualified Test.Optimizer

main :: IO ()
main = defaultMain $ testGroup "syscall-policy-engine"
  [ Test.Types.tests
  , Test.Codegen.tests
  , Test.Analysis.tests
  , Test.Optimizer.tests
  , Test.Verifier.tests
  ]
