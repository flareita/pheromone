//! The links of users behind NAT, all read by one thread (SPEC.md 6,
//! Links). A router may hold a thousand of them and each sends a Ping a
//! minute. A thread for each would keep a thousand stacks in memory, most
//! of them grown by the handshake and never given back.

use super::*;
use crate::wire::Unframer;
use std::io::Read;

/// Most bytes read from one link at a time.
const READ_CHUNK: usize = 16 * 1024;
/// How long the reader sleeps in `poll` when nothing happens. Only the
/// silence of links is checked this often.
const POLL_WAIT: Duration = Duration::from_secs(1);

/// A user's link, as the reading thread holds it.
pub(super) struct LinkIo {
    key: [u8; 32],
    peer: Peer,
    addr: SocketAddr,
    tx: SharedTx,
    stream: TcpStream,
    frames: Unframer,
    heard: Instant,
    /// A Peers answer is on its way: another request waits for it.
    answering: Arc<AtomicBool>,
}

impl Node {
    /// As a router: takes a user's link. The first Ping is answered here,
    /// then the link goes to the reading thread and this one ends.
    pub(super) fn serve_link(self: Arc<Self>, conn: Conn, addr: Option<SocketAddr>) -> Result<()> {
        let key = *conn.peer.key.as_bytes();
        let Some(addr) = addr else { bail!("link without address") };
        let Established { tx, mut rx, peer, .. } = conn;
        let tx: SharedTx = Arc::new(Mutex::new(tx));
        {
            let links = self.links_in.lock().unwrap();
            if links.len() >= MAX_LINKS_IN && !links.contains_key(&key) {
                let _ = tx.lock().unwrap().send(&Msg::Close(TOO_MANY_LINKS.into()));
                return Ok(());
            }
        }
        // A user that stops reading cannot hold the writers for ever.
        rx.get_ref().set_write_timeout(Some(HANDSHAKE_TIMEOUT))?;
        rx.get_ref().set_read_timeout(Some(HANDSHAKE_TIMEOUT))?;
        let answering = Arc::new(AtomicBool::new(false));
        // The link counts once it answered: one that fails here leaves an
        // older link of the same user in place.
        let alive = match rx.recv() {
            Ok(f) => self.link_frame(&peer, addr, &tx, &answering, f),
            Err(_) => false,
        };
        if !alive {
            return Ok(());
        }
        rx.get_ref().set_read_timeout(None)?;
        self.links_in.lock().unwrap().insert(key, LinkIn { tx: Arc::clone(&tx), addr });
        let (stream, frames) = rx.into_unframer();
        let link = LinkIo { key, peer, addr, tx, stream, frames, heard: Instant::now(), answering };
        self.new_links.lock().unwrap().push(link);
        self.new_link.notify_one();
        if !self.reading_links.swap(true, Ordering::Relaxed) {
            let n = Arc::clone(&self);
            thread::spawn(move || n.read_links());
        }
        Ok(())
    }

    /// The reading thread: waits in `poll` for any link to have data,
    /// takes the whole frames and drops links that closed, failed or went
    /// silent for `LINK_TIMEOUT`.
    fn read_links(self: Arc<Self>) {
        let mut links: Vec<LinkIo> = Vec::new();
        let mut buf = vec![0u8; READ_CHUNK];
        loop {
            let new = {
                let mut q = self.new_links.lock().unwrap();
                // Nothing to read: sleep until a link arrives.
                while links.is_empty() && q.is_empty() {
                    q = self.new_link.wait(q).unwrap();
                }
                std::mem::take(&mut *q)
            };
            for l in new {
                self.add_link(&mut links, l);
            }
            let ready = wait_readable(&links, POLL_WAIT);
            let now = Instant::now();
            // From the end: `swap_remove` brings to `i` only a link already
            // seen, so `ready[i]` always speaks of `links[i]`. A read on a
            // link `poll` did not name would block the thread.
            for i in (0..links.len()).rev() {
                let keep = if ready[i] {
                    self.read_link(&mut links[i], &mut buf, now)
                } else {
                    now.duration_since(links[i].heard) < LINK_TIMEOUT
                };
                if !keep {
                    let l = links.swap_remove(i);
                    self.drop_link(&l);
                }
            }
        }
    }

    /// A link from a user already linked replaces the old one.
    fn add_link(&self, links: &mut Vec<LinkIo>, l: LinkIo) {
        if let Some(i) = links.iter().position(|o| o.key == l.key) {
            let old = links.swap_remove(i);
            self.drop_link(&old);
        }
        links.push(l);
    }

    fn drop_link(&self, l: &LinkIo) {
        let _ = l.stream.shutdown(std::net::Shutdown::Both);
        self.unlink(l.key, &l.tx);
    }

    /// Forgets the link of `key` unless a newer one took its place.
    fn unlink(&self, key: [u8; 32], tx: &SharedTx) {
        let mut links = self.links_in.lock().unwrap();
        if links.get(&key).is_some_and(|l| Arc::ptr_eq(&l.tx, tx)) {
            links.remove(&key);
        }
    }

    /// Reads what a ready link sent. False when it must go.
    fn read_link(&self, l: &mut LinkIo, buf: &mut [u8], now: Instant) -> bool {
        // `poll` said there is something: a blocking read returns at once.
        match (&l.stream).read(buf) {
            Ok(0) | Err(_) => return false,
            Ok(n) => l.frames.push(&buf[..n]),
        }
        l.heard = now;
        loop {
            match l.frames.next() {
                Ok(Some(f)) => {
                    if !self.link_frame(&l.peer, l.addr, &l.tx, &l.answering, f) {
                        return false;
                    }
                }
                Ok(None) => return true,
                Err(_) => return false,
            }
        }
    }

    /// One frame from a user's link. False when the link ends. Nothing here
    /// waits on the network: what may wait runs in a thread of its own,
    /// and only as many as a well behaved user needs.
    fn link_frame(
        &self,
        peer: &Peer,
        addr: SocketAddr,
        tx: &SharedTx,
        answering: &Arc<AtomicBool>,
        f: Frame,
    ) -> bool {
        match f {
            Frame::Msg(Msg::Ping) => {
                // A writer busy on this link sends enough to keep it open.
                if let Ok(mut t) = tx.try_lock() {
                    return t.send(&Msg::Pong).is_ok();
                }
            }
            Frame::Announce(b) => self.learn(&b, peer, Some(addr), None),
            // One answer at a time: a user asks again after it.
            Frame::PeersRequest(cursor) if !answering.swap(true, Ordering::Relaxed) => {
                let (n, t, busy) = (self.self_arc(), Arc::clone(tx), Arc::clone(answering));
                thread::spawn(move || {
                    let _ = n.answer_peers(&mut t.lock().unwrap(), cursor, Some(addr));
                    busy.store(false, Ordering::Relaxed);
                });
            }
            // Over the limit before any thread starts.
            Frame::Call { token, .. } if !self.allow_call(*peer.key.as_bytes()) => {
                let fail = Frame::CallFailed { token, reason: NOT_AVAILABLE.into() };
                return tx.try_lock().map_or(true, |mut t| t.send(&fail).is_ok());
            }
            call @ Frame::Call { .. } => {
                let (n, p, t) = (self.self_arc(), peer.clone(), Arc::clone(tx));
                thread::spawn(move || n.link_call(p, addr, t, call));
            }
            Frame::RingAnswer { token, yes, candidates } => {
                if let Some(a) = self.answers.lock().unwrap().get(&token) {
                    let _ = a.send((yes, candidates));
                }
            }
            Frame::RingCancel(token) => {
                if let Some(g) = self.rings.lock().unwrap().get(&token) {
                    g.store(true, Ordering::Relaxed);
                }
            }
            Frame::Msg(Msg::Close(_)) => return false,
            _ => {}
        }
        true
    }
}

/// Which links have something to read, a close or an error, waiting at
/// most `wait`.
#[cfg(unix)]
fn wait_readable(links: &[LinkIo], wait: Duration) -> Vec<bool> {
    use std::os::fd::AsRawFd;
    let mut fds: Vec<libc::pollfd> = links
        .iter()
        .map(|l| libc::pollfd { fd: l.stream.as_raw_fd(), events: libc::POLLIN, revents: 0 })
        .collect();
    // SAFETY: `fds` is a valid array of `fds.len()` pollfd structs.
    let n =
        unsafe { libc::poll(fds.as_mut_ptr(), fds.len() as libc::nfds_t, wait.as_millis() as libc::c_int) };
    if n <= 0 {
        return vec![false; links.len()];
    }
    fds.iter().map(|f| f.revents != 0).collect()
}

#[cfg(windows)]
fn wait_readable(links: &[LinkIo], wait: Duration) -> Vec<bool> {
    use std::os::windows::io::AsRawSocket;
    #[repr(C)]
    struct WsaPollFd {
        fd: usize,
        events: i16,
        revents: i16,
    }
    /// POLLRDNORM | POLLRDBAND: data to read.
    const POLLIN: i16 = 0x0100 | 0x0200;
    #[link(name = "ws2_32")]
    unsafe extern "system" {
        fn WSAPoll(fds: *mut WsaPollFd, n: u32, timeout: i32) -> i32;
    }
    let mut fds: Vec<WsaPollFd> = links
        .iter()
        .map(|l| WsaPollFd { fd: l.stream.as_raw_socket() as usize, events: POLLIN, revents: 0 })
        .collect();
    // SAFETY: `fds` is a valid array of `fds.len()` WSAPOLLFD structs.
    let n = unsafe { WSAPoll(fds.as_mut_ptr(), fds.len() as u32, wait.as_millis() as i32) };
    if n <= 0 {
        return vec![false; links.len()];
    }
    fds.iter().map(|f| f.revents != 0).collect()
}
