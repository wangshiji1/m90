use std::fs::File;
use std::io::{BufRead, BufReader};
use std::path::PathBuf;

pub struct LocalFileReader {
    path: PathBuf,
}

impl LocalFileReader {
    pub fn new(path: &str) -> Self {
        Self {
            path: PathBuf::from(path),
        }
    }

    pub fn exists(&self) -> bool {
        self.path.exists()
    }

    pub fn path(&self) -> &PathBuf {
        &self.path
    }

    pub fn read_lines(&self) -> anyhow::Result<Box<dyn Iterator<Item = anyhow::Result<String>> + Send>> {
        let file = File::open(&self.path)?;
        let reader = BufReader::new(file);
        let iter = reader.lines().map(|r| r.map_err(|e| anyhow::anyhow!("{}", e)));
        Ok(Box::new(iter))
    }
}

pub struct DirectoryReader {
    dir: PathBuf,
    pattern: String,
}

impl DirectoryReader {
    pub fn new(dir: &str, pattern: &str) -> Self {
        Self {
            dir: PathBuf::from(dir),
            pattern: pattern.to_string(),
        }
    }

    pub fn find_files(&self) -> anyhow::Result<Vec<LocalFileReader>> {
        let mut readers = Vec::new();
        if !self.dir.exists() {
            anyhow::bail!("Directory does not exist: {:?}", self.dir);
        }

        for entry in std::fs::read_dir(&self.dir)? {
            let entry = entry?;
            let path = entry.path();
            if path.is_file() {
                let filename = path.file_name().unwrap_or_default().to_string_lossy();
                if self.pattern == "*" || filename.contains(&self.pattern) {
                    readers.push(LocalFileReader::new(&path.to_string_lossy()));
                }
            }
        }

        readers.sort_by(|a, b| a.path().cmp(b.path()));
        Ok(readers)
    }
}

pub fn read_local_file(path: &str) -> anyhow::Result<Vec<String>> {
    let reader = LocalFileReader::new(path);
    let lines: Vec<String> = reader
        .read_lines()?
        .filter_map(|r| r.ok())
        .collect();
    Ok(lines)
}
