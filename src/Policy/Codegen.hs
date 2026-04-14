{-# LANGUAGE DataKinds #-}
{-# LANGUAGE KindSignatures #-}
{-# LANGUAGE ScopedTypeVariables #-}

-- | BPF code generation from a 'Policy' to symbolic 'BpfInsn' instructions,
-- then resolution to concrete 'SockFilter' bytecode.
--
-- This module is the heart of the engine. You build a two-pass assembler:
--
--   1. 'compile' emits symbolic instructions with named labels for jumps
--   2. 'assemble' resolves labels to concrete byte offsets
--
-- === Architecture
--
-- The BPF program structure for a policy with rules R1, R2, ... Rn:
--
-- @
--   load seccomp_data.arch          -- verify architecture
--   jne  expected_arch -> kill
--   load seccomp_data.nr            -- load syscall number
--   jeq  R1.nr -> check_R1_args    -- dispatch to first matching rule
--   jeq  R2.nr -> check_R2_args
--   ...
--   jmp  default_action             -- no rule matched
--
--   check_R1_args:
--     load seccomp_data.args[i]     -- check argument constraints
--     jne  expected -> next_rule
--     ret  R1.action
--
--   ...
--   default_action:
--     ret  SECCOMP_RET_KILL_PROCESS -- default deny
-- @
module Policy.Codegen
  ( -- * Compilation
    compile,
    compileRule,

    -- * Assembly
    assemble,

    -- * seccomp_data field offsets
    offsetNr,
    offsetArch,
    offsetArgs,

    -- * SECCOMP_RET constants
    seccompRetAllow,
    seccompRetKill,
    seccompRetErrno,
    seccompRetTrace,
    seccompRetLog,
    seccompRetUserNotif,

    -- * Architecture audit values
    auditArchX86_64,
    auditArchAArch64,

    -- * Helpers
    actionToRet,
  )
where

import Data.Bits ((.&.), (.|.))
import Data.Map.Strict (Map)
import qualified Data.Map.Strict as Map
import Data.Word (Word8, Word16, Word32)
import Policy.Types

-------------------------------------------------------------------------------
-- seccomp_data field offsets (struct seccomp_data from linux/seccomp.h)
-------------------------------------------------------------------------------

-- | Offset of the syscall number field (int nr) in seccomp_data.
offsetNr :: Offset
offsetNr = Offset 0

-- | Offset of the architecture field (__u32 arch) in seccomp_data.
offsetArch :: Offset
offsetArch = Offset 4

-- | Offset of args[i] in seccomp_data. Each arg is a __u64 (8 bytes).
-- args[0] starts at byte 16.
--
-- For 64-bit argument values, you'll need to load the low 32 bits
-- and high 32 bits separately (BPF classic operates on 32-bit words).
-- Low 32 bits: offsetArgs i
-- High 32 bits: offsetArgs i + 4 (on little-endian)
offsetArgs :: ArgIndex -> Offset
offsetArgs (ArgIndex i) = Offset (16 + fromIntegral i * 8)

-------------------------------------------------------------------------------
-- SECCOMP_RET_* constants
-------------------------------------------------------------------------------

seccompRetAllow, seccompRetKill, seccompRetLog, seccompRetUserNotif :: Word32
seccompRetAllow = 0x7fff0000
seccompRetKill = 0x00000000
seccompRetLog = 0x7ffc0000
seccompRetUserNotif = 0x7fc00000

-- | SECCOMP_RET_ERRNO — OR the errno value into the low 16 bits.
seccompRetErrno :: Int -> Word32
seccompRetErrno e = 0x00050000 .|. (fromIntegral e .&. 0xffff)

-- | SECCOMP_RET_TRACE — OR the trace data into the low 16 bits.
seccompRetTrace :: Word32 -> Word32
seccompRetTrace d = 0x7ff00000 .|. (d .&. 0xffff)

-------------------------------------------------------------------------------
-- Architecture audit values (from linux/audit.h)
-------------------------------------------------------------------------------

auditArchX86_64, auditArchAArch64 :: Word32
auditArchX86_64 = 0xc000003e -- AUDIT_ARCH_X86_64
auditArchAArch64 = 0xc00000b7 -- AUDIT_ARCH_AARCH64

-------------------------------------------------------------------------------
-- Helpers
-------------------------------------------------------------------------------

-- | Convert an 'Action' to its SECCOMP_RET_* value.
actionToRet :: Action -> Word32
actionToRet Allow = seccompRetAllow
actionToRet Kill = seccompRetKill
actionToRet (Errno n) = seccompRetErrno n
actionToRet (Trace d) = seccompRetTrace (fromIntegral d)
actionToRet Notify = seccompRetUserNotif
actionToRet Log = seccompRetLog

-------------------------------------------------------------------------------
-- Pass 1: Symbolic compilation
-------------------------------------------------------------------------------

-- | Compile a single rule into symbolic BPF instructions.
--
-- Emits a label, argument constraint checks, and a return action.
-- On constraint mismatch, jumps to the next rule's block (or default_action).
compileRule :: Int -> Int -> Rule arch -> [BpfInsn]
compileRule ruleIndex totalRules rule =
  [InsLabel label]
    ++ concat (zipWith compileConstraint [0 :: Int ..] (ruleArgFilters rule))
    ++ [RetK (actionToRet (ruleAction rule))]
  where
    label = "rule_" ++ show ruleIndex ++ "_args"
    nextLabel =
      if ruleIndex + 1 < totalRules
        then "rule_" ++ show (ruleIndex + 1) ++ "_args"
        else "default_action"

    compileConstraint i (ArgEq idx val) =
      let checkLabel = emitCheckLabel label i
       in [ LdAbsW (offsetArgs idx),
            JneK (fromIntegral val) nextLabel checkLabel,
            InsLabel checkLabel
          ]
    compileConstraint i (ArgNeq idx val) =
      let checkLabel = emitCheckLabel label i
      in [
        LdAbsW (offsetArgs idx),
        JeqK (fromIntegral val) nextLabel checkLabel,
        InsLabel checkLabel
      ]
    compileConstraint i (ArgMasked idx mask' val) =
      let checkLabel = emitCheckLabel label i
      in [
        LdAbsW (offsetArgs idx),
        AluAndK (fromIntegral mask'),
        JneK (fromIntegral val) nextLabel checkLabel,
        InsLabel checkLabel
      ]
    compileConstraint i (ArgRange idx lo hi) =
      let checkLo = label ++ "_check_" ++ show i ++ "_lo"
          checkHi = label ++ "_check_" ++ show i ++ "_hi"
      in [
        LdAbsW (offsetArgs idx),
        JgeK (fromIntegral lo) checkLo nextLabel,
        InsLabel checkLo,
        JgeK (fromIntegral (hi + 1)) nextLabel checkHi,
        InsLabel checkHi
      ]
    compileConstraint _ ArgAny = []

    emitCheckLabel label' i = label' ++ "_check_" ++ show i

-- | Compile an entire policy into a symbolic BPF instruction stream.
--
-- Structure: arch check → syscall dispatch → rule argument blocks → default kill.
compile :: Policy 'X86_64 -> [BpfInsn]
compile policy =
  -- 1. arch check
  [
    LdAbsW offsetArch,
    JeqK auditArchX86_64 "arch_ok" "kill",
    InsLabel "arch_ok",
    -- 2. load syscall number
    LdAbsW offsetNr
  ]
  -- 3. dispatch: for each rule i, compare nr and jump to rule_i_args.
  ++ dispatch
  -- 4. rule argument blocks.
  ++ ruleBlocks
  -- 5. default + kill.
  ++ [
    InsLabel "default_action",
    RetK seccompRetKill,
    InsLabel "kill",
    RetK seccompRetKill
  ]
  where
    rules = policyRules policy
    numRules = length rules
    dispatch = concat (zipWith emitCheck [0..] rules)
    ruleBlocks = concat (zipWith (`compileRule` numRules) [0..] rules)

    emitCheck i r =
      let nr = unSyscallNr (ruleSyscall r)
          match = "rule_" ++ show i ++ "_args"
          miss = if i + 1 < numRules
                 then "check_" ++ show (i + 1)
                 else "default_action"
      in [ InsLabel ("check_" ++ show i), JeqK nr match miss]

-------------------------------------------------------------------------------
-- Pass 2: Label resolution (assembly)
-------------------------------------------------------------------------------

type LabelMap = Map String Int

buildLabelMap :: [BpfInsn] -> LabelMap
buildLabelMap = fst . foldl step (Map.empty, 0)
  where
    step :: (LabelMap, Int) -> BpfInsn -> (LabelMap, Int)
    step (m, pc) (InsLabel name) = (Map.insert name pc m, pc)
    step (m, pc) _               = (m, pc + 1)

-- | Resolve symbolic labels to concrete 'SockFilter' instructions.
--
-- Two-pass assembler:
--   1. Build a label → instruction-index map (labels emit nothing).
--   2. Convert each real instruction to 'SockFilter', replacing symbolic
--      labels with relative jump offsets.
assemble :: [BpfInsn] -> Either VerifyError [SockFilter]
assemble insns =
    mapM resolve indexed
  where
    labelMap  = buildLabelMap insns
    realInsns = filter (not . isLabel) insns
    indexed   = zip [0 :: Int ..] realInsns

    isLabel (InsLabel _) = True
    isLabel _            = False

    resolve :: (Int, BpfInsn) -> Either VerifyError SockFilter
    resolve (_, LdAbsW off)  = Right $ SockFilter 0x0020 0 0 (unOffset off)
    resolve (_, LdAbsH off)  = Right $ SockFilter 0x0028 0 0 (unOffset off)
    resolve (_, RetK val)    = Right $ SockFilter 0x0006 0 0 val
    resolve (_, AluAndK val) = Right $ SockFilter 0x0054 0 0 val
    resolve (_, TaxInsn)     = Right $ SockFilter 0x0007 0 0 0
    resolve (_, LdxImm val)  = Right $ SockFilter 0x0001 0 0 val
    resolve (i, JeqK  val tLbl fLbl) = resolveJump 0x0015 i val tLbl fLbl
    resolve (i, JneK  val tLbl fLbl) = resolveJump 0x0015 i val fLbl tLbl -- swapped
    resolve (i, JgeK  val tLbl fLbl) = resolveJump 0x0035 i val tLbl fLbl
    resolve (i, JsetK val tLbl fLbl) = resolveJump 0x0045 i val tLbl fLbl
    resolve (_, InsLabel _)          = Right $ SockFilter 0 0 0 0 -- never reached

    resolveJump :: Word16 -> Int -> Word32 -> Label -> Label
                -> Either VerifyError SockFilter
    resolveJump code idx val tLbl fLbl = do
      jt <- resolveOffset idx tLbl
      jf <- resolveOffset idx fLbl
      Right $ SockFilter code jt jf val

    resolveOffset :: Int -> String -> Either VerifyError Word8
    resolveOffset currentIdx lbl =
      case Map.lookup lbl labelMap of
        Nothing        -> Left (UndefinedLabel lbl)
        Just targetIdx ->
          let off = targetIdx - currentIdx - 1
          in if off < 0 || off > 255
               then Left (JumpOffsetOverflow currentIdx lbl off)
               else Right (fromIntegral off)




