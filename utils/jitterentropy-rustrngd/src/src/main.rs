mod hmac;
mod integrity;
mod jent_ffi;

use std::ffi::CString;
use std::io;
use std::os::fd::{AsRawFd, OwnedFd};
use std::thread;
use std::time::Duration;

use std::sync::Mutex;

use jent_ffi::EntropyCollector;
use libc::{
    access, ioctl, openlog, syslog, F_OK, LOG_CONS, LOG_DAEMON, LOG_ERR, LOG_INFO, LOG_PID,
};
use zeroize::{Zeroize, Zeroizing};

// syslog readiness check — /dev/log is the UNIX socket created by logd.
// openlog() + LOG_CONS provides a console fallback, but messages are lost
// until logd starts (START=13).  We buffer them and flush once /dev/log
// appears so no early-boot messages are dropped.
fn syslog_ready() -> bool {
    let path = b"/dev/log\0";
    unsafe { access(path.as_ptr() as *const libc::c_char, F_OK) == 0 }
}

// ---------------------------------------------------------------------------
// Logging — syslog(3) via libc, with early-boot buffer
// ---------------------------------------------------------------------------

macro_rules! log_err {
    ($($arg:tt)*) => (log(LOG_ERR, &format!($($arg)*)))
}
macro_rules! log_info {
    ($($arg:tt)*) => (log(LOG_INFO, &format!($($arg)*)))
}

fn log(level: libc::c_int, msg: &str) {
    static LOG_BUF: Mutex<Vec<(libc::c_int, String)>> = Mutex::new(Vec::new());

    let cmsg = CString::new(msg).unwrap_or_else(|_| CString::new("").unwrap());

    // If logd is up, drain any buffered messages first, then send this one.
    if syslog_ready() {
        let mut guard = LOG_BUF.lock().unwrap();
        for (lvl, m) in guard.drain(..) {
            let c = CString::new(m.as_str()).unwrap();
            unsafe {
                syslog(lvl, c"%s".as_ptr(), c.as_ptr());
            }
        }
        unsafe {
            syslog(level, c"%s".as_ptr(), cmsg.as_ptr());
        }
        return;
    }

    // logd not running yet — try syslog anyway (LOG_CONS hits console),
    // then buffer for replay once /dev/log appears.
    unsafe {
        syslog(level, c"%s".as_ptr(), cmsg.as_ptr());
    }
    LOG_BUF.lock().unwrap().push((level, msg.to_string()));
}

// RNDADDENTROPY = _IOW('R', 0x03, int[2])
// Computed explicitly so the derivation is auditable and a size change is obvious.
//   direction WRITE = 1  → bits 31:30
//   size = sizeof(int[2]) = 8 bytes → bits 29:16
//   type = 'R' = 0x52    → bits 15:8
//   nr   = 0x03           → bits 7:0
// Result: 0x40085203 (bit 31 clear, positive i32). Cast to the ioctl type at
// the call site — c_int on musl, c_ulong on glibc.
const RNDADDENTROPY: i32 = (1i32 << 30) | (8 << 16) | (0x52 << 8) | 0x03;

/// Entropy injected per write: 384 bits (48 bytes).
const ENTROPY_BYTES: usize = 48;
const ENTROPY_WRITE_ATTEMPTS: usize = 10;

/// Mirrors the kernel's struct rand_pool_info with a fixed 48-byte payload.
/// The kernel reads buf_size bytes starting at buf[0], so this layout is
/// equivalent to declaring `__u32 buf[]` with 48 bytes allocated after it.
#[repr(C)]
#[derive(Zeroize)]
struct RandPoolInfo {
    entropy_count: i32, // credited entropy in bits
    buf_size: i32,      // payload size in bytes
    buf: [u8; ENTROPY_BYTES],
}

// ---------------------------------------------------------------------------
// Entropy injection
// ---------------------------------------------------------------------------

/// Read entropy and inject it through RNDADDENTROPY. Return an error on a read
/// failure or after all write attempts fail.
///
/// Credits only the bytes actually returned by jent_read_entropy — a short read
/// is valid under health-test constraints, and over-crediting would mislead the
/// kernel's entropy accounting.
fn inject_entropy(collector: &mut EntropyCollector, fd: &OwnedFd) -> Result<(), String> {
    inject_entropy_with(
        |buf| collector.read(buf),
        |pool| {
            let ret = unsafe {
                ioctl(
                    fd.as_raw_fd(),
                    RNDADDENTROPY as _,
                    pool as *const RandPoolInfo,
                )
            };
            if ret < 0 {
                return Err(io::Error::last_os_error());
            }
            Ok(())
        },
        thread::sleep,
    )
}

fn inject_entropy_with(
    read: impl FnOnce(&mut [u8]) -> isize,
    mut write: impl FnMut(&RandPoolInfo) -> io::Result<()>,
    mut wait: impl FnMut(Duration),
) -> Result<(), String> {
    // Read into the ioctl payload so a single drop wipes all sampled bytes,
    // including any partial output from a failed read.
    let mut pool = Zeroizing::new(RandPoolInfo {
        entropy_count: 0,
        buf_size: 0,
        buf: [0; ENTROPY_BYTES],
    });
    let ret = read(&mut pool.buf);
    if ret < 0 {
        return Err(format!("jent_read_entropy returned {}", ret));
    }

    // Credit only what was actually written — ret may be less than ENTROPY_BYTES.
    pool.entropy_count = (ret * 8) as i32;
    pool.buf_size = ret as i32;

    for _ in 1..ENTROPY_WRITE_ATTEMPTS {
        if write(&pool).is_ok() {
            return Ok(());
        }
        wait(Duration::from_secs(1));
    }
    write(&pool).map_err(|e| {
        format!("RNDADDENTROPY ioctl failed after {ENTROPY_WRITE_ATTEMPTS} attempts: {e}")
    })
}

#[test]
fn entropy_read_failure_skips_the_ioctl() {
    let result = inject_entropy_with(
        |buf| {
            buf[..2].copy_from_slice(&[1, 2]);
            -3
        },
        |_| panic!("failed entropy read must never reach the kernel"),
        |_| panic!("failed entropy read must never wait for a retry"),
    );
    assert_eq!(result.unwrap_err(), "jent_read_entropy returned -3");
}

#[test]
fn entropy_write_reuses_the_sample_until_success() {
    for success_at in [1, 3, 10] {
        let sample_ptr = std::cell::Cell::new(std::ptr::null());
        let mut attempts = 0;
        let mut waits = Vec::new();
        let result = inject_entropy_with(
            |buf| {
                sample_ptr.set(buf.as_ptr());
                buf[..2].copy_from_slice(&[1, 2]);
                2
            },
            |pool| {
                assert_eq!(pool.buf.as_ptr(), sample_ptr.get());
                assert_eq!(pool.entropy_count, 16);
                assert_eq!(pool.buf_size, 2);
                assert_eq!(&pool.buf[..2], &[1, 2]);
                attempts += 1;
                if attempts == success_at {
                    Ok(())
                } else {
                    Err(io::Error::other("try again"))
                }
            },
            |duration| waits.push(duration),
        );
        assert_eq!(result, Ok(()));
        assert_eq!(attempts, success_at);
        assert_eq!(waits, vec![Duration::from_secs(1); success_at - 1]);
    }
}

#[test]
fn entropy_write_stops_after_ten_failures() {
    let mut attempts = 0;
    let mut waits = Vec::new();
    let result = inject_entropy_with(
        |_| ENTROPY_BYTES as isize,
        |_| {
            attempts += 1;
            Err(io::Error::other(format!("write {attempts} failed")))
        },
        |duration| waits.push(duration),
    );
    assert_eq!(attempts, 10);
    assert_eq!(waits, vec![Duration::from_secs(1); 9]);
    assert_eq!(
        result.unwrap_err(),
        "RNDADDENTROPY ioctl failed after 10 attempts: write 10 failed"
    );
}

// ---------------------------------------------------------------------------
// Capability dropping (Linux-only)
// ---------------------------------------------------------------------------

#[cfg(not(target_os = "linux"))]
fn drop_caps() -> Result<(), String> {
    Ok(())
}

#[cfg(target_os = "linux")]
fn drop_caps() -> Result<(), String> {
    const CAP_VERSION_3: u32 = 0x20080522;
    const CAP_SYS_ADMIN: u32 = 21;

    #[repr(C)]
    struct CapHeader {
        version: u32,
        pid: libc::c_int,
    }

    #[repr(C)]
    #[derive(Copy, Clone)]
    struct CapData {
        effective: u32,
        permitted: u32,
        inheritable: u32,
    }

    let header = CapHeader {
        version: CAP_VERSION_3,
        pid: 0,
    };
    let mask = 1u32 << CAP_SYS_ADMIN;
    let data = [
        CapData {
            effective: mask,
            permitted: mask,
            inheritable: 0,
        },
        CapData {
            effective: 0,
            permitted: 0,
            inheritable: 0,
        },
    ];

    let ret =
        unsafe { libc::syscall(libc::SYS_capset, &header as *const CapHeader, data.as_ptr()) };
    if ret < 0 {
        return Err(format!("capset failed: {}", io::Error::last_os_error()));
    }

    let ret = unsafe {
        libc::prctl(
            libc::PR_SET_NO_NEW_PRIVS,
            1 as libc::c_ulong,
            0 as libc::c_ulong,
            0 as libc::c_ulong,
            0 as libc::c_ulong,
        )
    };
    if ret < 0 {
        return Err(format!(
            "prctl(PR_SET_NO_NEW_PRIVS) failed: {}",
            io::Error::last_os_error()
        ));
    }

    Ok(())
}

#[cfg(all(test, target_os = "linux"))]
#[test]
#[ignore = "requires CAP_SYS_ADMIN in the test process"]
fn drop_caps_sets_linux_thread_security_state() {
    drop_caps().expect("apply the daemon's privilege restrictions");

    // Linux applies these changes to the calling test thread.
    let status = std::fs::read_to_string("/proc/thread-self/status").unwrap();
    for (field, expected) in [
        ("CapEff:", "0000000000200000"),
        ("CapPrm:", "0000000000200000"),
        ("CapInh:", "0000000000000000"),
        ("NoNewPrivs:", "1"),
    ] {
        let actual = status
            .lines()
            .find_map(|line| line.strip_prefix(field))
            .unwrap();
        assert_eq!(actual.trim(), expected, "{field}");
    }
}

// ---------------------------------------------------------------------------
// Reseed interval
// ---------------------------------------------------------------------------

/// Fixed reseed interval in seconds.
///
/// At an assumed kernel RNG output rate of 1024 bits/s, 2^17 bits takes 128 s.
/// This timer controls daemon injections into the kernel's entropy pool.
const RESEED_INTERVAL_SECS: u64 = 128;

#[test]
fn reseed_interval_is_128_seconds() {
    assert_eq!(RESEED_INTERVAL_SECS, 128);
}

// ---------------------------------------------------------------------------
// Integrity block — embedded at build time, verified at runtime
// ---------------------------------------------------------------------------

#[used]
static INTEGRITY_BLOCK: integrity::IntegrityBlock = integrity::IntegrityBlock {
    tag: integrity::INTEGRITY_TAG,
    key: [
        0x9A, 0x2F, 0xD7, 0x14, 0x8B, 0x63, 0xE1, 0x55, 0xC4, 0x0D, 0x7A, 0xB9, 0xFE, 0x32, 0x85,
        0x41, 0x6E, 0x90, 0xAC, 0xD3, 0x27, 0x5B, 0x68, 0xF1, 0x4F, 0x82, 0xB6, 0xED, 0x19, 0x7C,
        0x53, 0xA8, 0x04, 0xFB, 0x96, 0xAD, 0xC1, 0x5A, 0x45, 0x83, 0x3C, 0x96, 0x8C, 0x84, 0x72,
        0x2A, 0xF6, 0x80, 0xE9, 0xFF, 0xCA, 0x64, 0x3D, 0x3A, 0x0D, 0x15, 0x05, 0xA8, 0x6B, 0x59,
        0x80, 0xC7, 0x18, 0x63,
    ],
    hmac: [integrity::PLACEHOLDER_BYTE; jent_ffi::SHA3_512_DIGEST_SIZE],
};

// ---------------------------------------------------------------------------
// HMAC-SHA3-512 self-test
// ---------------------------------------------------------------------------

fn hex_decode(s: &str) -> Vec<u8> {
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).expect("invalid hex"))
        .collect()
}

/// NIST ACVP HMAC-SHA3-512-2.0 known-answer test (tcId=70).
///
/// Python's hmac module supplies the full 64-byte expected digest. Its
/// first 20 bytes match the MAC published in expectedResults.json.
///
/// Returns 0 on success, 1 on failure.
fn hmac_selftest() -> i32 {
    let key = hex_decode(
        "9C745624C31C6F2D4B4EAF91ADD6F54E4099D58E6EF53191C0A0ECED92C33F79\
         FEC7D5948A7301188D2E97DEE7341194779EEE4F21C1C37108E197C535FC5BE3\
         2C96C5BF6B6CEC2FE8F65032673972576521EAEEA76C10C487",
    );
    let msg = hex_decode(
        "DE16334C49EF1BD894D70BA6B31EDD55E29DD51AF15BD9706DA9A1581C3C2F6B\
         42158A2CCB7259BD3A9CDDD07E6577F1CA6D19FE9E3C326843FEBFA2AD567471\
         A7890B2B0FA8C3FB",
    );
    let expected = hex_decode(
        "3ED37C963D1C578177BDCDEB53CC3912B4BDC8C4982853675FBE16DAC7ED733D\
         F8EF436D3B73143593B6CCBFA5115A3930BF07E8F9B4925DB7802DE5F6694BFF",
    );

    let mac = hmac::hmac_sha3_512(&key, &msg);

    if mac != expected[..] {
        return 1;
    }

    0
}

#[test]
fn hmac_sha3_512_known_answer() {
    assert_eq!(hmac_selftest(), 0);
}

// Set the timer restriction explicitly so init_ex cannot try the internal timer.
const COLLECTOR_FLAGS: libc::c_uint =
    jent_ffi::JENT_FORCE_FIPS | jent_ffi::JENT_NTG1 | jent_ffi::JENT_DISABLE_INTERNAL_TIMER;

#[test]
fn collector_flags_enable_fips_and_ntg1_with_hardware_timer() {
    // Bits 4, 5, and 6 in jitterentropy 3.7.0 select these three options.
    assert_eq!(COLLECTOR_FLAGS, 0x70);
}

// ---------------------------------------------------------------------------
// Main
// ---------------------------------------------------------------------------

#[test]
fn startup_returns_integrity_errors_to_main() {
    let error = run().unwrap_err();
    assert!(error.starts_with("integrity check failed: "), "{error}");
}

fn main() {
    // Set up syslog before any logging.
    // LOG_PID includes PID in each message; LOG_CONS routes to console on failure.
    let ident =
        CString::new("jitterentropy-rustrngd").unwrap_or_else(|_| CString::new("").unwrap());
    unsafe {
        openlog(ident.as_ptr(), LOG_CONS | LOG_PID, LOG_DAEMON);
    }

    if let Err(error) = run() {
        log_err!("{error} — aborting");
        std::process::exit(1);
    }
}

fn run() -> Result<(), String> {
    const VERSION: &str = env!("JENT_RNGRD_VERSION");
    const RELEASE: &str = env!("JENT_RNGRD_RELEASE");
    const JENT_LIB_VER: &str = env!("JENT_LIB_VERSION");

    log_info!(
        "jitterentropy-rustrngd v{}-{} starting (libjitterentropy v{}), reseed interval {}s",
        VERSION,
        RELEASE,
        JENT_LIB_VER,
        RESEED_INTERVAL_SECS
    );

    // SHA-3 known-answer test — must pass before any use
    let ret = unsafe { jent_ffi::jent_sha3_tester() };
    if ret != 0 {
        return Err(format!("jent_sha3_tester failed: {ret}"));
    }
    log_info!("jent_sha3_tester passed");

    // HMAC-SHA3-512 known-answer test — must pass before any use
    let ret = hmac_selftest();
    if ret != 0 {
        return Err(format!("hmac_sha3_512 selftest failed: {ret}"));
    }
    log_info!("hmac_sha3_512 selftest passed");

    // Integrity check — verify the binary was properly built and has not been
    // tampered with. Computes HMAC-SHA3-512 over the executable load segments
    // with the same exclusions as the build-time patcher and compares
    // it against the digest embedded during the post-build patching step.
    integrity::check_integrity(&INTEGRITY_BLOCK)
        .map_err(|e| format!("integrity check failed: {e}"))?;
    log_info!("integrity check passed");

    // jitterentropy self-test — must pass before any use
    let ret = unsafe { jent_ffi::jent_entropy_init_ex(jent_ffi::JENT_MIN_OSR, COLLECTOR_FLAGS) };
    if ret != 0 {
        return Err(format!("jent_entropy_init_ex failed: {ret}"));
    }
    log_info!("jent_entropy_init_ex self-test passed (FIPS and NTG.1)");

    let mut collector = unsafe { EntropyCollector::new(jent_ffi::JENT_MIN_OSR, COLLECTOR_FLAGS) }
        .ok_or("jent_entropy_collector_alloc failed")?;

    // Open /dev/random for entropy injection
    let fd: OwnedFd = std::fs::OpenOptions::new()
        .write(true)
        .open("/dev/random")
        .map_err(|e| format!("cannot open /dev/random: {e}"))?
        .into();

    // Drop all capabilities except CAP_SYS_ADMIN (needed for RNDADDENTROPY).
    // Done after the fd is open so we retain the ability to ioctl but shed
    // everything else (CAP_NET_ADMIN, CAP_SYS_RAWIO, etc.).
    drop_caps().map_err(|e| format!("capability drop failed: {e}"))?;
    log_info!("capabilities restricted to CAP_SYS_ADMIN");

    // Initial seed — written before the daemon enters its sleep loop so that
    // /dev/random is unblocked as early as possible in the boot cycle.
    inject_entropy(&mut collector, &fd).map_err(|e| format!("initial seed failed: {e}"))?;
    log_info!("injected initial 384 bits into /dev/random");

    // logd starts at START=13 — later than us.  Wait for /dev/log to appear
    // so buffered early-boot messages get flushed to syslog before the long
    // sleep.  Timeout 30 s so we never block indefinitely.
    for _ in 0..60 {
        if syslog_ready() {
            log_info!("logd available, flushing early-boot buffer");
            break;
        }
        thread::sleep(Duration::from_millis(500));
    }

    // Periodic reseed loop
    loop {
        thread::sleep(Duration::from_secs(RESEED_INTERVAL_SECS));
        inject_entropy(&mut collector, &fd).map_err(|e| format!("reseed failed: {e}"))?;
        log_info!("reseeded /dev/random (384 bits)");
    }
}
