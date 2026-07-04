use std::{alloc::System, process::ExitCode};
use clap::Parser;
use client::{get_device_info, patch_snipaste};


#[derive(Parser, Debug)]
#[command(version, about, long_about = None)]
struct Args {

    #[arg(short, long)]
    patch: bool,
}


fn main() -> ExitCode{

    let args = Args::parse();
    if args.patch {

        if !patch_snipaste() {
            return ExitCode::FAILURE;
        }
    }

    get_device_info();
    ExitCode::SUCCESS
}
