use std::collections::HashMap;
use std::os::fd::{AsFd, IntoRawFd};
use std::path::Path;
use std::process::ExitCode;

use msixvc::layout::PAGE_SIZE;
use msixvc::xvd::{SegmentFile, XvdFile, package_relative_path};
use nix::sys::signal::{Signal, kill};
use nix::unistd::Pid;
#[cfg(target_os = "linux")]
use rustix::fs::{MemfdFlags, memfd_create};
use rustix::io::{FdFlags, fcntl_getfd, fcntl_setfd};
#[cfg(not(target_os = "linux"))]
use tempfile::{tempdir, tempfile, tempfile_in};
use tokio::fs::{File, OpenOptions};
use tokio::process::Command;
use xodus::tokens::TokenManager;

use crate::license::get_license;

/// Name the descriptor after the file it holds.
///
/// A memfd's name is what /proc/<pid>/maps and /proc/<pid>/fd show for it, and
/// with every image called "xodus" a process with several of them mapped is
/// unreadable while debugging: the main image, the subgames and the tools all
/// look alike. Naming each one after its own file costs nothing and is the
/// truth about what the descriptor contains.
///
/// It is a name and not a path, so it does not make the image findable. That
/// was worth checking, because EasyAntiCheat reads /proc/<pid>/maps two
/// milliseconds into "Starting Wine module mapping" looking for the game
/// binary. With "/memfd:HaloInfinite.exe (deleted)" in the map it still stops
/// with 'Failed to locate the game binary (Wine)', so it is matching the path
/// rather than the leaf -- and nothing that maps from a descriptor can satisfy
/// that. Only an image mapped from a real file at the real path can.
#[cfg(target_os = "linux")]
fn make_temp_file(_folder: &str, name: &str) -> std::io::Result<std::fs::File> {
    // memfd names may not contain '/', and the package spells its paths with
    // backslashes, so take the last component either way.
    let leaf = name
        .rsplit(['\\', '/'])
        .next()
        .filter(|s| !s.is_empty())
        .unwrap_or("xodus");
    // A valid package filename can exceed Linux's 249-byte memfd label limit.
    // The label is diagnostic only, so use the generic label in that case.
    let label = if leaf.len() <= 249 { leaf } else { "xodus" };
    let fd = memfd_create(label, MemfdFlags::CLOEXEC).map_err(std::io::Error::from)?;
    Ok(std::fs::File::from(fd))
}

#[cfg(not(target_os = "linux"))]
fn make_temp_file(folder: &str, _name: &str) -> std::io::Result<std::fs::File> {
    if folder.is_empty() {
        tempfile()
    } else {
        tempfile_in(folder)
    }
}

#[cfg(target_os = "macos")]
async fn prepare(lfiles: &HashMap<String, SegmentFile>) -> (impl AsyncFnOnce(), String) {
    let disk_size: u64 = lfiles
        .iter()
        .filter(|f| f.1.keep_encrypted)
        .map(|f| f.1.length + 4 * PAGE_SIZE as u64)
        .reduce(|o, s| o + s)
        .unwrap();

    let device_s = String::from_utf8(
        Command::new("/usr/bin/hdiutil")
            .arg("attach")
            .arg("-nomount")
            .arg(format!("ram://{}", disk_size.div_ceil(256)))
            .output()
            .await
            .unwrap()
            .stdout,
    )
    .unwrap();

    let device = device_s.trim();

    let vol = uuid::Uuid::new_v4().to_string();

    let fmt = Command::new("/sbin/newfs_hfs")
        .arg("-v")
        .arg(vol)
        .arg(device)
        .status()
        .await
        .unwrap();
    assert!(fmt.success());

    let mount_dir_obj = tempdir().unwrap();
    let mount_dir = mount_dir_obj.path().to_str().unwrap();

    let mnt = Command::new("/sbin/mount")
        .arg("-t")
        .arg("hfs")
        .arg("-o")
        .arg("nobrowse")
        .arg("-v")
        .arg(device)
        .arg(mount_dir)
        .status()
        .await
        .unwrap();
    assert!(mnt.success());
    let mount_dir_cl = mount_dir.to_string();
    let device_cl = device.to_string();
    (
        async move || {
            let mnt = Command::new("/sbin/umount")
                .arg("-f")
                .arg(mount_dir_cl)
                .status()
                .await
                .unwrap();
            assert!(mnt.success());

            let mnt = Command::new("/usr/bin/hdiutil")
                .arg("detach")
                .arg("-force")
                .arg(&device_cl)
                .status()
                .await
                .unwrap();
            assert!(mnt.success());
        },
        mount_dir.to_owned(),
    )
}

#[cfg(not(target_os = "macos"))]
async fn prepare(_lfiles: &HashMap<String, SegmentFile>) -> (impl AsyncFnOnce(), String) {
    (async || {}, "".to_owned())
}

/// Add the programs that the package's own table leaves out.
///
/// The table lists what is in the encrypted sections. A program in the plain
/// part of the package is only in its filesystem, and it can be the game itself:
/// Minecraft for Windows has its executable there.
fn add_plain_programs(
    files: &mut HashMap<String, SegmentFile>,
    plain: HashMap<String, SegmentFile>,
) {
    for (name, mut file) in plain {
        if name.to_ascii_lowercase().ends_with(".exe") {
            files.entry(name).or_insert_with(|| {
                file.keep_encrypted = true;
                file
            });
        }
    }
}

pub async fn run(
    client: &reqwest::Client,
    tokens: &TokenManager,
    source: String,
    wine: String,
    exe: Option<String>,
    market: Option<String>,
) -> ExitCode {
    let _installation = match crate::download_state::player(std::path::Path::new(&source)) {
        Ok(guard) => guard,
        Err(error) => {
            eprintln!("{error}");
            return ExitCode::FAILURE;
        }
    };

    let mut lfiles: HashMap<String, SegmentFile> = HashMap::new();

    let out: &Path = Path::new(&source);
    let out_absolute = std::fs::canonicalize(out).unwrap();
    let final_path = out.join(".xodus-streaming.msixvc");

    let mut file = OpenOptions::new()
        .read(true)
        .open(final_path.to_owned())
        .await
        .unwrap();

    let xvd = XvdFile::parse(&mut file).await.expect("no err");

    let files = xvd.parse_user_package_files(&mut file).await.expect("ok");
    for (k, v) in &files {
        if k == "SegmentMetadata.bin" {
            let sfiles = xvd.parse_segment_metadata(&mut file, v).await.expect("ok");
            lfiles = sfiles;
        }
    }

    if lfiles.is_empty() {
        // Classic files
        let sfiles = xvd
            .parse_ntfs_segment_metadata(&mut file, false)
            .await
            .expect("ok");
        for (n, sfile) in &sfiles {
            if sfile.length.div_ceil(PAGE_SIZE as u64) as usize != sfile.data_hashs.len() {
                println!("{}: {} {}", n, sfile.offset, sfile.length);
            }
        }
        lfiles.extend(sfiles);
    } else {
        match xvd.parse_ntfs_segment_metadata(&mut file, true).await {
            Ok(plain) => add_plain_programs(&mut lfiles, plain),
            Err(err) => eprintln!("could not read the package filesystem: {err}"),
        }
    }

    let license = get_license(
        client,
        tokens,
        xvd.content_id().to_string(),
        market.unwrap_or("neutral".to_string()),
    )
    .await;
    if let Err(err) = license {
        eprintln!("{}", err);
        return ExitCode::FAILURE;
    }
    let (key, game_splicense) = license.unwrap();
    if game_splicense.content_keys.len() != 1 {
        eprintln!(
            "unexpected number of content keys {}",
            game_splicense.content_keys.len()
        );
        return ExitCode::FAILURE;
    }
    let Some((_, content_key)) = game_splicense.content_keys.into_iter().next() else {
        return ExitCode::FAILURE;
    };

    let full_key = content_key.unpack(&key).expect("failed to unpack");

    let mut fds = vec![];

    let (cleanup, mount_dir) = prepare(&lfiles).await;

    for file in &lfiles {
        if !file.1.keep_encrypted {
            continue;
        }
        // The name comes from the package; it must not reach outside the
        // game's folder, here any more than when it was installed.
        let relative = match package_relative_path(file.0) {
            Ok(relative) => relative,
            Err(err) => {
                eprintln!("{err}");
                return ExitCode::FAILURE;
            }
        };
        let source_path = out.join(relative);

        let mut game_exe = File::from_std(make_temp_file(&mount_dir, file.0).unwrap());

        let mut i = File::open(&source_path).await.unwrap();

        xvd.mount_mem_fd(&mut i, &mut game_exe, file.1, *full_key, |_, _| {})
            .await
            .unwrap();

        let stdf = game_exe.into_std().await;

        let mut flags = fcntl_getfd(stdf.as_fd()).unwrap();
        flags.remove(FdFlags::CLOEXEC);
        fcntl_setfd(stdf.as_fd(), flags).unwrap();

        fds.push((file.0, stdf.into_raw_fd()));
    }

    let mut env_value = String::new();
    let nt_prefix = out_absolute.to_string_lossy().replace("/", "\\");
    let nt_prefix = nt_prefix.trim_end_matches('\\');

    let mut nt_entry = None;

    for fd in fds {
        if !env_value.is_empty() {
            env_value.push('|');
        }

        let nt_suffix = fd.0.trim_start_matches('\\');
        // Two spellings of one path, and they are not interchangeable.
        //
        // The map is keyed by the NT path, because that is the name the loader
        // has in hand when it decides whether an image comes from a descriptor.
        //
        // What gets passed as the command line has to be the ordinary Win32
        // path. Proton hands it to steam.exe, which calls CreateProcessW with a
        // null application name -- so the string is parsed as a Win32 path, and
        // an NT one is treated as relative: `\??\Z:\...` becomes
        // `Z:\??\Z:\...`, which resolves to nothing and surfaces as
        // "Failed to create process ...: 2" with the file plainly on disk.
        let win32_path = format!("Z:{}\\{}", nt_prefix, nt_suffix);
        let nt_path = format!("\\??\\{win32_path}");
        if let Some(exe) = &exe {
            if exe == fd.0 {
                nt_entry = Some(win32_path)
            }
        } else if nt_entry.is_none() {
            nt_entry = Some(win32_path)
        }

        env_value.push_str(&format!("{}:{}", fd.1, nt_path))
    }

    let Some(nt_entry) = nt_entry else {
        eprintln!("Could not find .exe");
        return ExitCode::FAILURE;
    };

    let mut wn = Command::new(wine)
        .arg(nt_entry)
        .env("WINE_DLL_FILE_MAP", env_value)
        .spawn()
        .unwrap();

    let pid = wn.id().unwrap();

    ctrlc::set_handler(move || {
        if pid > 0 {
            let _ = kill(Pid::from_raw(pid as i32), Signal::SIGINT);
        }
    })
    .expect("failed to install Ctrl+C handler");

    let status = wn.wait().await.unwrap();

    cleanup().await;

    ExitCode::from(status.code().map(|c| c as u8).unwrap_or(0))
}

#[cfg(test)]
mod plain_program_tests {
    use super::*;

    fn file(offset: u64, keep_encrypted: bool) -> SegmentFile {
        SegmentFile {
            offset,
            length: 10,
            data_hashs: vec![],
            keep_encrypted,
        }
    }

    #[test]
    fn a_program_that_only_the_filesystem_has_is_mapped_too() {
        let mut files = HashMap::from([
            ("data\\a.bin".to_string(), file(1, false)),
            ("Tool.exe".to_string(), file(2, true)),
        ]);
        let plain = HashMap::from([
            ("Game.exe".to_string(), file(3, false)),
            ("bin\\Other.EXE".to_string(), file(4, false)),
            ("Tool.exe".to_string(), file(5, false)),
            ("logo.png".to_string(), file(6, false)),
        ]);
        add_plain_programs(&mut files, plain);
        assert_eq!(files.len(), 4);
        assert!(files["Game.exe"].keep_encrypted);
        assert!(files["bin\\Other.EXE"].keep_encrypted);
        // The table's own entry stays as it is.
        assert_eq!(files["Tool.exe"].offset, 2);
        assert!(!files.contains_key("logo.png"));
    }
}
