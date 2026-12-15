//! Spawning a traced child is not possible on current Redox: proc:<pid>/trace and /mem went away
//! when the proc scheme moved to userspace. Use `--attach PID` (src/attach.rs). old-tracker#41
use super::{Registers, Target};
use crate::Result;
use gdb_remote_protocol::{Error, StopReason};

pub struct Os;

impl Target for Os {
    fn new(_program: String, _args: Vec<String>) -> Result<Os, Box<dyn std::error::Error>> {
        Err("spawning is not supported on Redox; use --attach PID".into())
    }
    fn status_native(&self) -> StopReason { StopReason::Signal(5) }
    fn pid(&self) -> u32 { 0 }
    fn getregs(&self) -> Result<Registers> { Err(Error::Unimplemented) }
    fn setregs(&self, _regs: &Registers) -> Result<()> { Err(Error::Unimplemented) }
    fn getmem(&self, _address: usize, _memory: &mut [u8]) -> Result<usize> { Err(Error::Unimplemented) }
    fn setmem(&self, _address: usize, _memory: &[u8]) -> Result<()> { Err(Error::Unimplemented) }
    fn step(&self, _signal: Option<u8>) -> Result<Option<u64>> { Err(Error::Unimplemented) }
    fn cont(&self, _signal: Option<u8>) -> Result<()> { Err(Error::Unimplemented) }
    fn path(&self, _pid: usize) -> Result<Vec<u8>> { Err(Error::Unimplemented) }
}
