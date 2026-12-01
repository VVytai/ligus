//! The control channel's framing (vsock port `PORT_CONTROL`). Shared word
//! for word with `ligus-vmm`. A frame is one type byte, a big-endian u32
//! length and that many bytes; a length over [`MAX_FRAME`] ends the channel.

use std::io::{self, Read, Write};

pub const MAX_FRAME: usize = 1 << 20;

/// Host → guest: the [`super::spec::GuestTurn`] as JSON (first frame, once).
pub const SPEC: u8 = 1;
/// Host → guest: bytes for the program's stdin.
pub const STDIN: u8 = 2;
/// Host → guest: the program's stdin is closed.
pub const STDIN_EOF: u8 = 3;
/// Host → guest: deliver a signal (i32, big-endian) to the program's group.
pub const SIGNAL: u8 = 4;
/// Guest → host: the program's stdout and stderr.
pub const STDOUT: u8 = 5;
pub const STDERR: u8 = 6;
/// Guest → host: the program's exit code (i32; 128 + n for signal n). Last.
pub const EXIT: u8 = 7;
/// Guest → host: the guest couldn't start the program (UTF-8). Last.
pub const ERROR: u8 = 8;
/// Guest → host: mounts and relays are up; the program is starting.
pub const READY: u8 = 9;

pub fn write_frame(w: &mut impl Write, kind: u8, payload: &[u8]) -> io::Result<()> {
    if payload.len() > MAX_FRAME {
        return Err(io::Error::new(io::ErrorKind::InvalidInput, "frame too large"));
    }
    let mut head = [0u8; 5];
    head[0] = kind;
    head[1..].copy_from_slice(&(payload.len() as u32).to_be_bytes());
    w.write_all(&head)?;
    w.write_all(payload)?;
    w.flush()
}

/// The next frame, or `None` at a clean end of stream.
pub fn read_frame(r: &mut impl Read) -> io::Result<Option<(u8, Vec<u8>)>> {
    let mut head = [0u8; 5];
    match r.read_exact(&mut head[..1]) {
        Ok(()) => {}
        Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => return Ok(None),
        Err(e) => return Err(e),
    }
    r.read_exact(&mut head[1..])?;
    let len = u32::from_be_bytes([head[1], head[2], head[3], head[4]]) as usize;
    if len > MAX_FRAME {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "frame too large"));
    }
    let mut buf = vec![0u8; len];
    r.read_exact(&mut buf)?;
    Ok(Some((head[0], buf)))
}

pub fn i32_payload(v: i32) -> [u8; 4] {
    v.to_be_bytes()
}

pub fn payload_i32(p: &[u8]) -> Option<i32> {
    Some(i32::from_be_bytes(p.get(..4)?.try_into().ok()?))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trip_and_limits() {
        let mut buf = Vec::new();
        write_frame(&mut buf, STDOUT, b"hello").unwrap();
        write_frame(&mut buf, EXIT, &i32_payload(-3)).unwrap();
        let mut r = &buf[..];
        assert_eq!(read_frame(&mut r).unwrap(), Some((STDOUT, b"hello".to_vec())));
        let (k, p) = read_frame(&mut r).unwrap().unwrap();
        assert_eq!((k, payload_i32(&p)), (EXIT, Some(-3)));
        assert_eq!(read_frame(&mut r).unwrap(), None);
        // A length over the cap is refused before anything is allocated.
        let bad = [STDOUT, 0xff, 0xff, 0xff, 0xff];
        assert!(read_frame(&mut &bad[..]).is_err());
        assert!(write_frame(&mut Vec::new(), STDOUT, &vec![0; MAX_FRAME + 1]).is_err());
        // A truncated frame is an error, not a clean end.
        assert!(read_frame(&mut &[STDOUT, 0, 0, 0, 9, 1][..]).is_err());
    }
}
