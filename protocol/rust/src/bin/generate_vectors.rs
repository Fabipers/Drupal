use screenlink_protocol::vectors::generate_all_vectors;
use std::env;
use std::fs;
use std::path::PathBuf;

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let mut args = env::args().skip(1);
    let mut out_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../vectors");

    while let Some(arg) = args.next() {
        if arg == "--out" {
            let val = args.next().ok_or("--out requires a directory path")?;
            out_dir = PathBuf::from(val);
        } else {
            return Err(format!("unknown argument: {arg}").into());
        }
    }

    fs::create_dir_all(&out_dir)?;

    let (manifest, files) = generate_all_vectors();
    for (name, bytes) in &files {
        fs::write(out_dir.join(name), bytes)?;
    }

    let mut manifest_json = serde_json::to_string_pretty(&manifest)?;
    manifest_json.push('\n');
    fs::write(out_dir.join("manifest.json"), manifest_json)?;

    println!(
        "Generated {} golden .bin files + manifest.json in {}",
        files.len(),
        out_dir.display()
    );
    Ok(())
}
