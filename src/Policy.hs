-- | Top-level re-export module for the syscall policy engine.
--
-- Syscall number modules are NOT re-exported here because they have
-- overlapping names (sys_read, sys_write, etc.). Import them qualified:
--
-- @
-- import qualified Policy.Syscall.X86_64 as X
-- import qualified Policy.Syscall.AArch64 as A
-- @
module Policy
  ( -- * Core types
    module Policy.Types
    -- * Semantic analysis
  , module Policy.Analysis
    -- * Code generation
  , module Policy.Codegen
    -- * Optimiser
  , module Policy.Optimizer
    -- * Verification
  , module Policy.Verifier
    -- * Installation
  , module Policy.Install
  ) where

import Policy.Types
import Policy.Analysis
import Policy.Codegen
import Policy.Optimizer
import Policy.Verifier
import Policy.Install
