{-# LANGUAGE DataKinds #-}
{-# LANGUAGE DerivingStrategies #-}
{-# LANGUAGE GeneralizedNewtypeDeriving #-}
{-# LANGUAGE KindSignatures #-}

-- | Core types for the syscall policy engine.
--
-- The phantom type on 'SyscallNr' is the key architectural insight:
-- the compiler enforces that you cannot mix syscall numbers from
-- different architectures in a single policy.
module Policy.Types
  ( -- * Architecture tag
    Arch (..),

    -- * Syscall numbers
    SyscallNr (..),

    -- * Argument constraints
    ArgConstraint (..),
    ArgIndex (..),

    -- * Actions
    Action (..),

    -- * Rules and policies
    Rule (..),
    Policy (..),

    -- * BPF instruction types
    BpfInsn (..),
    Label,
    Offset (..),
    SockFilter (..),

    -- * Errors
    PolicyError (..),
    VerifyError (..),
  )
where

import Data.Word (Word16, Word32, Word64, Word8)
import Foreign.Storable (Storable (..))

-- | Architecture discriminator. Used as a phantom type parameter
-- to prevent mixing syscall numbers across architectures.
data Arch = X86_64 | AArch64
  deriving (Show, Eq, Ord)

-- | A syscall number tagged with its architecture.
--
-- @SyscallNr \@X86_64 0@ is @read(2)@ on x86-64.
-- @SyscallNr \@AArch64 0@ is @io_setup(2)@ on aarch64.
--
-- The phantom type ensures you cannot put an AArch64 syscall number
-- into an X86_64 policy — the compiler rejects it.
newtype SyscallNr (arch :: Arch) = SyscallNr {unSyscallNr :: Word32}
  deriving (Show, Eq, Ord)
  deriving newtype (Num)

-- | Argument position index (0..5 for syscall args).
newtype ArgIndex = ArgIndex {unArgIndex :: Int}
  deriving (Show, Eq, Ord)
  deriving newtype (Num, Enum)

-- | Constraint on a single syscall argument.
data ArgConstraint
  = -- | arg[i] == value
    ArgEq !ArgIndex !Word64
  | -- | arg[i] /= value
    ArgNeq !ArgIndex !Word64
  | -- | (arg[i] & mask) == value
    ArgMasked !ArgIndex !Word64 !Word64
  | -- | lo <= arg[i] <= hi
    ArgRange !ArgIndex !Word64 !Word64
  | -- | no constraint (matches everything)
    ArgAny
  deriving (Show, Eq, Ord)

-- | What the kernel should do when a rule matches.
data Action
  = -- | SECCOMP_RET_ALLOW
    Allow
  | -- | SECCOMP_RET_KILL_PROCESS
    Kill
  | -- | SECCOMP_RET_ERRNO with the given errno value
    Errno !Int
  | -- | SECCOMP_RET_TRACE with the given data
    Trace !Word16
  | -- | SECCOMP_RET_USER_NOTIF
    Notify
  | -- | SECCOMP_RET_LOG (allow but log)
    Log
  deriving (Show, Eq, Ord)

-- | A single rule in a policy: match a syscall number + argument
-- constraints, then take an action.
data Rule (arch :: Arch) = Rule
  { ruleSyscall :: !(SyscallNr arch),
    ruleArgFilters :: ![ArgConstraint],
    ruleAction :: !Action
  }
  deriving (Show, Eq)

-- | A complete policy for a specific architecture.
newtype Policy (arch :: Arch) = Policy {policyRules :: [Rule arch]}
  deriving (Show, Eq)

-------------------------------------------------------------------------------
-- BPF instruction types
-------------------------------------------------------------------------------

-- | Symbolic label for jump targets in the two-pass assembler.
type Label = String

-- | Byte offset into the seccomp_data structure.
-- These correspond to fields in struct seccomp_data:
--
-- @
-- struct seccomp_data {
--     int   nr;                     -- offset 0
--     __u32 arch;                   -- offset 4
--     __u64 instruction_pointer;    -- offset 8
--     __u64 args[6];                -- offset 16, 24, 32, 40, 48, 56
-- };
-- @
newtype Offset = Offset {unOffset :: Word32}
  deriving (Show, Eq, Ord)
  deriving newtype (Num)

-- | Symbolic BPF instruction. These are emitted by codegen (pass 1)
-- and resolved to concrete 'SockFilter' instructions in pass 2.
data BpfInsn
  = -- | BPF_LD | BPF_W | BPF_ABS — load 32-bit word from seccomp_data
    LdAbsW !Offset
  | -- | BPF_LD | BPF_H | BPF_ABS — load 16-bit half from seccomp_data
    LdAbsH !Offset
  | -- | if A == k then goto jt else goto jf
    JeqK !Word32 !Label !Label
  | -- | if A != k then goto jt else goto jf
    JneK !Word32 !Label !Label
  | -- | if A >= k then goto jt else goto jf
    JgeK !Word32 !Label !Label
  | -- | if A & k then goto jt else goto jf
    JsetK !Word32 !Label !Label
  | -- | return immediate value
    RetK !Word32
  | -- | A &= k
    AluAndK !Word32
  | -- | A -> X
    TaxInsn
  | -- | X = k
    LdxImm !Word32
  | -- | Pseudo-instruction: marks a label position (emits nothing)
    InsLabel !Label
  deriving (Show, Eq)

-- | Concrete BPF instruction matching the kernel's @struct sock_filter@.
--
-- Layout: @{ __u16 code; __u8 jt; __u8 jf; __u32 k; }@ — 8 bytes total.
data SockFilter = SockFilter
  { sfCode :: !Word16,
    sfJt :: !Word8,
    sfJf :: !Word8,
    sfK :: !Word32
  }
  deriving (Show, Eq)

instance Storable SockFilter where
  sizeOf _ = 8
  alignment _ = 4
  peek ptr = do
    code <- peekByteOff ptr 0
    jt <- peekByteOff ptr 2
    jf <- peekByteOff ptr 3
    k <- peekByteOff ptr 4
    let strut = SockFilter code jt jf k
    return strut
  poke ptr sf = do
    pokeByteOff ptr 0 (sfCode sf)
    pokeByteOff ptr 2 (sfJt sf)
    pokeByteOff ptr 3 (sfJf sf)
    pokeByteOff ptr 4 (sfK sf)

-------------------------------------------------------------------------------
-- Error types
-------------------------------------------------------------------------------

-- | Errors from semantic analysis.
data PolicyError (arch :: Arch)
  = -- | Two rules overlap on syscall+args but disagree on action
    ConflictingRules (Rule arch) (Rule arch) String
  | -- | No default-deny rule; syscalls may fall through to ALLOW
    NoCatchAll
  | -- | Policy has no rules at all
    EmptyPolicy
  deriving (Show, Eq)

-- | Errors from BPF verification.
data VerifyError
  = -- | A back-edge from instruction i to instruction j (program is not a DAG)
    BackEdge Int Int
  | -- | Execution path through instruction i does not reach a RET
    NoReturn Int
  | -- | Instruction at index i has an undefined BPF opcode
    InvalidOpcode Int Word16
  | -- | Instruction at index i has a jump target outside [0, len)
    JumpOutOfBounds Int Int Int
  | -- | Program exceeds the 4096-instruction kernel limit
    ProgramTooLong Int
  | -- | Label is undefined.
    UndefinedLabel String
  | -- | Jump target overflows.
    JumpOffsetOverflow Int String Int
  deriving (Show, Eq)
