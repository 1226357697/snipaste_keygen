use windows_sys::Win32::Foundation::ERROR_SUCCESS;
use windows_sys::Win32::NetworkManagement::NetManagement::{
    NetApiBufferFree, NetWkstaGetInfo, WKSTA_INFO_100,
};
use blake2::{
    Blake2sVar,
    digest::{Update, VariableOutput},
};
use serde_json::json;
use flate2::{Compression, write::GzEncoder};

use base64::{engine::general_purpose, Engine as _};
use sysinfo::System;
use std::fs::{self, OpenOptions};
use std::os::windows::fs::FileExt;
use std::thread::sleep;
use std::time::Duration;
use std::{
    fs::File,
    io::{self, Read, Write},
    path::{Path, PathBuf}
};
use sha2::{Digest, Sha256};
use std::process::{Command, Stdio};

mod utils;
use utils::get_machine_guid;

fn wide_ptr_to_string(ptr: *const u16) -> String {
    if ptr.is_null() {
        return String::new();
    }
    let mut len = 0;

    unsafe {
        while *ptr.add(len) != 0 {
            len += 1;
        }

        let slice = std::slice::from_raw_parts(ptr, len);
        String::from_utf16_lossy(slice)
    }
}

fn get_dom() -> Result<String, std::io::Error> {
    let mut buf: *mut u8 = std::ptr::null_mut();

    let status =
        unsafe { NetWkstaGetInfo(std::ptr::null(), 100, &mut buf as *mut _) };

    if status != ERROR_SUCCESS {
        return Err(std::io::Error::from_raw_os_error(status as i32));
    }

    let info = unsafe { &*(buf as *const WKSTA_INFO_100) };
    let dom =  wide_ptr_to_string(info.wki100_langroup);
    unsafe {NetApiBufferFree(buf as *const _)};

    Ok(dom)
}

fn x_blake2_128(data:&[u8], r_sz:usize)->Vec<u8> {
    let mut  hasher = Blake2sVar::new(16).unwrap();

    hasher.update(b"Snipaste 2");
    hasher.update(b"1");
    hasher.update(data);

    let mut out = [0u8; 16];
    hasher.finalize_variable(&mut out).unwrap();

    out[16 - r_sz..].to_vec()
}

fn format_string_with_separator(
    input: &str,
    separator: &str,
    first_step: usize,
    subsequent_step: usize,
) -> String {
    if separator.is_empty() || input.is_empty() {
        return input.to_string();
    }

    let mut result = String::new();
    let mut pos = 0;
    let len = input.len();
    let mut step = first_step;

    while pos < len {
        if pos > 0 {
            result.push_str(separator);
        }

        let actual_step = step.min(len - pos);

        result.push_str(&input[pos..pos + actual_step]);

        pos += actual_step;
        step = subsequent_step;
    }

    result
}

fn calculate_adjacent_char_diff_sum(input: &str) -> String {
    if input.is_empty() {
        return "0".to_string();
    }

    let bytes = input.as_bytes();
    let length = bytes.len();

    if length == 1 {
        return input.to_string();
    }

    let mut total_diff_sum: usize = 0;

    for i in 1..length {
        let prev = bytes[i - 1];
        let curr = bytes[i];

        total_diff_sum += curr.abs_diff(prev) as usize;
    }

    let index = total_diff_sum % length;

    (bytes[index] as char).to_string()
}

fn gen_machineid(r_sz:usize)-> Option<String> {

    let Ok(guid) = get_machine_guid() else{
        return None;
    };

    let hash_bytes = x_blake2_128(guid.as_bytes(), r_sz);
    let mut s  = hash_bytes.iter()
    .map(|b| format!("{:02X}", b))
    .collect::<String>();

    s = format_string_with_separator(s.as_str(), "-", 4, 8);

    let raw = s.replace('-', "");

    s.push_str(&calculate_adjacent_char_diff_sum(&raw));
    s.push('1');

    return  Some(s);
}

fn create_license_json(name:String, dom:String, machineid:String) ->String{
    let iat_string = "2026-06-25 12:01:01";
    let time_string = "2099-01-01 11:11:11";
    let lic = "12138".to_string();
    let email = "12138@kunkun.com";
    let device = 666u32;

    let license = json!({
        "nam": name,
        "eml": email,
        "lic": lic,
        "dev": device,
        "pln": "Personal",
        "dom": dom,
        "api":0,
        "iat": iat_string,
        "exp": time_string,
        "exx": time_string,
        "ref": time_string,
        "hwi": {
            "machineid": machineid,
            "platform": 1,
            "domain": "",
        },
    });

    serde_json::to_string(&license).unwrap()
}


fn gen_device_info( dom:&String, machineid:&String) ->String{

    let info = json!({
        "dom": dom,
        "machineid": machineid,
    });

    serde_json::to_string(&info).unwrap()
}

fn gzip_base64(str:&String) -> Result<String, std::io::Error>{
    let mut encoder = GzEncoder::new(Vec::new(), Compression::default());
    encoder.write_all(str.as_bytes())?;

    let compressed = encoder.finish()?;
    let encoded = general_purpose::STANDARD.encode(compressed);
    Ok(encoded)
}

fn find_snipaste_path() -> Result<PathBuf, String> {
    let s = System::new_all();

    let path = s
        .processes_by_exact_name("Snipaste.exe".as_ref())
        .next()
        .ok_or_else(|| "not found Snipaste.exe".to_string())?
        .exe()
        .ok_or_else(|| "can't get the path of Snipaste.exe".to_string())?;

    Ok(path.to_path_buf())
}

fn kill_snipaste() {
    let system = System::new_all();

    for process in system.processes_by_exact_name("Snipaste.exe".as_ref()) {
        let ok = process.kill();
        println!("kill {:?}: {}", process.name(), ok);
    }
}

fn file_sha256(path: impl AsRef<Path>) -> io::Result<String> {
    let mut file = File::open(path)?;
    let mut hasher = Sha256::new();

    let mut buf = [0u8; 8192];

    loop {
        let n = file.read(&mut buf)?;

        if n == 0 {
            break;
        }

        Digest::update(&mut hasher,&buf[..n]);
    }

    let result = hasher.finalize();

    Ok(hex::encode(result))
}

//Snipaste_original hash: 29aac14eca91aa8fe3d44207212078599800509d3381123fd0def34d0b19b33a
//Snipaste_patched hash: 37e73e116f866615bbb8e1f3ddf731798167f51c00e6782e89dc1aaf9f9fd340

fn make_bak_file_path(path: impl AsRef<Path>) -> PathBuf{
    let path = path.as_ref();

    let stem = path.file_stem().unwrap().to_string_lossy();
    let ext = path.extension().map(|e| e.to_string_lossy());

    let new_file_name = match ext {
            Some(ext) => format!("{stem}_bak.{ext}"),
            None => format!("{stem}_bak"),
    };
    path.with_file_name(new_file_name)
}

fn do_patch_snipaste(path: impl AsRef<Path>) -> io::Result<()>{
    let path = path.as_ref();

    let hash = file_sha256(path)?;

    if hash == "37e73e116f866615bbb8e1f3ddf731798167f51c00e6782e89dc1aaf9f9fd340" {
        println!("The file has already been pacthed");
        return  Ok(());
    }

    if hash == "29aac14eca91aa8fe3d44207212078599800509d3381123fd0def34d0b19b33a" {
        print!("Do you want to patch the file [Y/n]?");
        io::stdout().flush()?;

        let mut input = String::new();
        io::stdin().read_line(&mut input).expect("failed to read line");
        let input = input.trim();

        if input.eq_ignore_ascii_case("y") || input.is_empty(){

            println!("killing snipaste");
            kill_snipaste();

            println!("copy the bak file");
            fs::copy(path, make_bak_file_path(path))?;
            sleep(Duration::from_millis(800));

            println!("patching the file");
            let mut file = OpenOptions::new().write(true).open(path)?;
            let patch_bytes:[u8; 3] = [0xB3, 0x01, 0x90];
            let pacth_offset = 0x24ac80u64;
            file.seek_write(&patch_bytes, pacth_offset)?;
            file.flush()?;
            drop(file);
            
            println!("pacth successful");
            let hash = file_sha256(path)?;
            if hash != "37e73e116f866615bbb8e1f3ddf731798167f51c00e6782e89dc1aaf9f9fd340" {
                
                return Err(io::Error::new(io::ErrorKind::Other, format!("failed to patch the file: {:?}", path) ));
            } 

            println!("restart snipaste");
            Command::new(path)        
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .spawn()?;

        } else {
            println!("cancelled");
        }
        return Ok(());
    }

    return  Err(io::Error::new(io::ErrorKind::Unsupported, format!("unsupported version path: {:?}", path)));

}

pub fn patch_snipaste() ->bool {

    println!("patching the snipaste");
    let path = find_snipaste_path().unwrap_or_else(|e| {
        println!("{:?}", e);
        print!("Please input the snipaste path: ");
        let _ = io::stdout().flush();

        let mut input = String::new();
        io::stdin()
            .read_line(&mut input)
            .expect("failed to read stdio");
        let input = input.trim();
        PathBuf::from(input)
    });

    if !path.exists() {
        eprintln!("The file {:?} doesn't exit.", path);
        return  false;
    }

    println!("path: {:?} hash:{:?}", path, file_sha256(&path).unwrap());
    match do_patch_snipaste(&path) {
        Err(e)=>{
            println!("failed to patch the snipatse. cause:{:#?}",e);
            return false;
        },
        _=> return  true,
    }

}

pub fn get_device_info() {

    let machineid = gen_machineid(9).expect("Failed to the gen machineid");
    let dom = get_dom().expect("Failed to get the dom");
    let device_info = gen_device_info(&dom, &machineid);
    let encoded_device = gzip_base64(&device_info).expect("Failed to encode the device information");

    println!("The device information is {encoded_device}");
}