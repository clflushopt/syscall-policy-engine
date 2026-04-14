{-# LANGUAGE DataKinds #-}

-- | FFI bindings to the C installation shim.
--
-- This module bridges the Haskell '[SockFilter]' program to the
-- C functions that actually interact with the kernel's seccomp API.
module Policy.Install
  ( -- * Installation
    installPolicy
    -- * Full pipeline
  , compileAndInstall
  ) where

import Foreign.C.Types (CSize(..), CInt(..))
import Foreign.C.Error (throwErrnoIfMinus1_)
import Foreign.Marshal.Array (withArrayLen)
import Foreign.Ptr (Ptr)

import Policy.Types
import Policy.Analysis (analyzePolicy)
import Policy.Codegen (compile, assemble)
import Policy.Optimizer (optimize)
import Policy.Verifier (verify)

-------------------------------------------------------------------------------
-- FFI imports
-------------------------------------------------------------------------------

foreign import ccall safe "install_filter"
  c_install_filter :: Ptr SockFilter -> CSize -> IO CInt

-- | Install a compiled BPF program into the kernel.
--
-- Marshals the '[SockFilter]' to a C array via the 'Storable' instance,
-- then calls the C shim. On macOS this is a no-op stub that prints
-- the program to stderr. On Linux it calls prctl + seccomp(2).
installPolicy :: [SockFilter] -> IO ()
installPolicy insns =
  withArrayLen insns $ \len ptr ->
    throwErrnoIfMinus1_ "install_filter" $
      c_install_filter ptr (fromIntegral len)

-------------------------------------------------------------------------------
-- Full pipeline
-------------------------------------------------------------------------------

-- | The complete pipeline: analyze → compile → optimize → assemble → verify → install.
--
-- Each stage can fail with a diagnostic. Policy analysis warnings are
-- non-fatal (returned but don't block compilation). Assembly errors,
-- verification errors, and install failures are fatal.
compileAndInstall :: Policy 'X86_64 -> IO (Either String ())
compileAndInstall policy = do
  -- 1. Semantic analysis — collect warnings, get reordered policy
  let (_warnings, ordered) = analyzePolicy policy

  -- 2. Compile to symbolic BPF
  let symbolic = compile ordered

  -- 3. Optimize
  let optimized = optimize symbolic

  -- 4. Assemble to concrete SockFilter
  case assemble optimized of
    Left err -> return $ Left ("assembly failed: " ++ show err)
    Right concrete ->
      -- 5. Verify
      case verify concrete of
        Left errs -> return $ Left ("verification failed: " ++ show errs)
        Right () -> do
          -- 6. Install
          installPolicy concrete
          return $ Right ()
