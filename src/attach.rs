//! Read-only attach to a running process on current Redox (old-tracker#41).
//!
//! `/scheme/proc/attach/<pid>` (root only; procmgr, base branch i41-proc-attach) gives the process
//! handle; `dup("thread-N")` the kernel context handle of thread N; `regs/int` its registers (the
//! kernel stops the context for the read) and `addrspace` its address space, whose pages we map
//! into our own (fmap of the addrspace fd = Grant::borrow) to read memory. Threads are not resumed
//! or stepped: this is for post-mortem style inspection of hung processes.
use std::{borrow::Cow, convert::TryFrom, fs::File, os::fd::AsRawFd, sync::Mutex};

use gdb_remote_protocol::{
    Error, Handler, Id, MemoryRegion, ProcessType, StopReason, ThreadId, VContFeature,
};

use crate::os::Registers;

const PAGE: usize = 4096;

struct Thread {
    regs: usize,
    addrspace: usize,
}

pub struct Attached {
    pid: u32,
    _proc: File,
    threads: Vec<Thread>,
    current: Mutex<usize>,
}

fn dup(fd: usize, what: &str) -> libredox::error::Result<usize> {
    libredox::call::dup(fd, what.as_bytes())
}

impl Attached {
    pub fn new(pid: u32) -> Result<Attached, Box<dyn std::error::Error>> {
        let proc_file = File::open(format!("/scheme/proc/attach/{pid}"))
            .map_err(|e| format!("open /scheme/proc/attach/{pid}: {e} (root, and the i41 procmgr needed)"))?;
        let pfd = proc_file.as_raw_fd() as usize;
        let mut threads = Vec::new();
        for idx in 0.. {
            let Ok(tfd) = dup(pfd, &format!("thread-{idx}")) else { break };
            let regs = dup(tfd, "regs/int").map_err(|e| format!("thread {idx} regs/int: {e}"))?;
            let addrspace = dup(tfd, "addrspace").map_err(|e| format!("thread {idx} addrspace: {e}"))?;
            threads.push(Thread { regs, addrspace });
        }
        if threads.is_empty() {
            return Err("process has no threads".into());
        }
        eprintln!("attached to pid {pid}: {} threads", threads.len());
        Ok(Attached { pid, _proc: proc_file, threads, current: Mutex::new(0) })
    }

    fn thread(&self) -> usize {
        *self.current.lock().unwrap()
    }
}

impl Handler for Attached {
    fn attached(&self, _pid: Option<u64>) -> Result<ProcessType, Error> {
        Ok(ProcessType::Attached)
    }
    fn halt_reason(&self) -> Result<StopReason, Error> {
        Ok(StopReason::Signal(5))
    }
    fn query_supported_features(&self) -> Vec<String> {
        vec![String::from("qXfer:features:read+")]
    }
    fn query_supported_vcont(&self) -> Result<Cow<'static, [VContFeature]>, Error> {
        Ok(Cow::Borrowed(&[]))
    }
    fn thread_list(&self, reset: bool) -> Result<Vec<ThreadId>, Error> {
        if !reset {
            return Ok(Vec::new());
        }
        Ok((0..self.threads.len())
            .map(|i| ThreadId { pid: Id::Id(self.pid), tid: Id::Id(i as u32 + 1) })
            .collect())
    }
    fn current_thread(&self) -> Result<Option<ThreadId>, Error> {
        Ok(Some(ThreadId { pid: Id::Id(self.pid), tid: Id::Id(self.thread() as u32 + 1) }))
    }
    fn set_current_thread(&self, id: ThreadId) -> Result<(), Error> {
        if let Id::Id(tid) = id.tid {
            let idx = (tid as usize).saturating_sub(1);
            if idx < self.threads.len() {
                *self.current.lock().unwrap() = idx;
            }
        }
        Ok(())
    }
    fn read_general_registers(&self) -> Result<Vec<u8>, Error> {
        let t = &self.threads[self.thread()];
        let mut raw = syscall::IntRegisters::default();
        syscall::read(t.regs, &mut raw).map_err(|_| Error::Error(1))?;
        let r = Registers {
            rax: Some(raw.rax as u64), rbx: Some(raw.rbx as u64), rcx: Some(raw.rcx as u64),
            rdx: Some(raw.rdx as u64), rsi: Some(raw.rsi as u64), rdi: Some(raw.rdi as u64),
            rbp: Some(raw.rbp as u64), rsp: Some(raw.rsp as u64), r8: Some(raw.r8 as u64),
            r9: Some(raw.r9 as u64), r10: Some(raw.r10 as u64), r11: Some(raw.r11 as u64),
            r12: Some(raw.r12 as u64), r13: Some(raw.r13 as u64), r14: Some(raw.r14 as u64),
            r15: Some(raw.r15 as u64), rip: Some(raw.rip as u64),
            eflags: Some(raw.rflags as u32), cs: Some(raw.cs as u32), ss: Some(raw.ss as u32),
            ..Registers::default()
        };
        let mut out = Vec::new();
        r.encode(&mut out);
        Ok(out)
    }
    fn read_memory(&self, region: MemoryRegion) -> Result<Vec<u8>, Error> {
        let t = &self.threads[self.thread()];
        let (addr, len) = (region.address as usize, region.length as usize);
        let mut out = Vec::with_capacity(len);
        let mut pos = addr;
        let end = addr.saturating_add(len);
        while pos < end {
            let page = pos & !(PAGE - 1);
            let map = syscall::Map {
                offset: page,
                size: PAGE,
                flags: syscall::MapFlags::PROT_READ | syscall::MapFlags::MAP_SHARED,
                address: 0,
            };
            let Ok(local) = (unsafe { syscall::fmap(t.addrspace, &map) }) else { break };
            let n = (page + PAGE).min(end) - pos;
            let src = unsafe { std::slice::from_raw_parts((local + (pos - page)) as *const u8, n) };
            out.extend_from_slice(src);
            let _ = unsafe { syscall::funmap(local, PAGE) };
            pos += n;
        }
        if out.is_empty() && len > 0 {
            return Err(Error::Error(1));
        }
        Ok(out)
    }
    fn read_bytes(&self, object: String, annex: String, offset: u64, length: u64) -> Result<(Vec<u8>, bool), Error> {
        match (&*object, &*annex) {
            ("features", "target.xml") => {
                let xml = include_bytes!("../target-desc.xml");
                let start = usize::try_from(offset).unwrap_or(usize::MAX);
                if start >= xml.len() {
                    return Ok((Vec::new(), true));
                }
                let end = start.saturating_add(usize::try_from(length).unwrap_or(0)).min(xml.len());
                Ok((xml[start..end].to_vec(), false))
            }
            _ => Err(Error::Unimplemented),
        }
    }
    /// `monitor maps`: the grants of the address space (base, size, flags, file offset), to find the
    /// load base of a PIE for `add-symbol-file FILE -o BASE`.
    fn invoke(&self, cmd: &[u8]) -> Result<String, Error> {
        if cmd != b"maps" {
            return Err(Error::Unimplemented);
        }
        let t = &self.threads[self.thread()];
        let mut out = String::new();
        let mut offset = 0u64;
        loop {
            let mut buf = [syscall::GrantDesc::default(); 16];
            let bytes = unsafe {
                std::slice::from_raw_parts_mut(buf.as_mut_ptr() as *mut u8, std::mem::size_of_val(&buf))
            };
            let f = std::mem::ManuallyDrop::new(unsafe { <File as std::os::fd::FromRawFd>::from_raw_fd(t.addrspace as i32) });
            let n = std::os::unix::fs::FileExt::read_at(&*f, bytes, offset).map_err(|_| Error::Error(1))?;
            if n == 0 || offset > (1 << 20) {
                break;
            }
            offset += n as u64;
            for g in &buf[..n / std::mem::size_of::<syscall::GrantDesc>()] {
                out.push_str(&format!("{:#x}-{:#x} flags {:#x} offset {:#x}\n", g.base, g.base + g.size, g.flags.bits(), g.offset));
            }
        }
        Ok(out)
    }
    fn detach(&self, _pid: Option<u64>) -> Result<(), Error> {
        Ok(())
    }
}
