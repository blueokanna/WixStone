use std::fs;
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};

use eframe::egui;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(super) enum Theme {
    #[default]
    Light,
    Dark,
    Amoled,
}

impl Theme {
    pub const ALL: [Self; 3] = [Self::Light, Self::Dark, Self::Amoled];

    pub fn label(self, chinese: bool) -> &'static str {
        match self {
            Self::Light if chinese => "亮色",
            Self::Light => "Light",
            Self::Dark if chinese => "暗色",
            Self::Dark => "Dark",
            Self::Amoled => "AMOLED",
        }
    }

    fn key(self) -> &'static str {
        match self {
            Self::Light => "light",
            Self::Dark => "dark",
            Self::Amoled => "amoled",
        }
    }
}

fn preference_path() -> Option<PathBuf> {
    fn directory(name: &str) -> Option<PathBuf> {
        std::env::var_os(name)
            .map(PathBuf::from)
            .filter(|p| p.is_absolute())
    }

    #[cfg(windows)]
    let root = directory("APPDATA")?;
    #[cfg(target_os = "macos")]
    let root = directory("HOME")?.join("Library/Application Support");
    #[cfg(all(unix, not(target_os = "macos")))]
    let root =
        directory("XDG_CONFIG_HOME").or_else(|| directory("HOME").map(|p| p.join(".config")))?;
    Some(root.join("WixStone").join("theme"))
}

fn read_theme(path: &Path) -> Option<Theme> {
    let info = path.symlink_metadata().ok()?;
    if !info.is_file() || info.len() > 16 {
        return None;
    }
    let mut value = String::new();
    fs::File::open(path)
        .ok()?
        .take(17)
        .read_to_string(&mut value)
        .ok()?;
    Theme::ALL
        .into_iter()
        .find(|t| value.len() <= 16 && t.key() == value.trim())
}

fn write_theme(path: &Path, theme: Theme) -> io::Result<()> {
    let parent = path.parent().ok_or(io::ErrorKind::InvalidInput)?;
    fs::create_dir_all(parent)?;
    let mut file = tempfile::NamedTempFile::new_in(parent)?;
    writeln!(file, "{}", theme.key())?;
    file.persist(path)?;
    Ok(())
}

#[derive(Default)]
pub(super) struct Appearance {
    pub theme: Theme,
    pub unsaved: bool,
    path: Option<PathBuf>,
}

impl Appearance {
    pub fn load() -> Self {
        Self::from_path(preference_path())
    }

    pub(super) fn from_path(path: Option<PathBuf>) -> Self {
        Self {
            theme: path.as_deref().and_then(read_theme).unwrap_or_default(),
            unsaved: false,
            path,
        }
    }

    pub fn select(&mut self, ctx: &egui::Context, theme: Theme) {
        if self.theme != theme || self.unsaved {
            self.theme = theme;
            theme.apply(ctx);
            self.unsaved = !self
                .path
                .as_deref()
                .is_some_and(|p| write_theme(p, theme).is_ok());
            ctx.request_repaint();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn missing_invalid_or_unwritable_preferences_do_not_block_theme_changes() -> io::Result<()> {
        let dir = tempfile::tempdir()?;
        let path = dir.path().join("theme");
        let ctx = egui::Context::default();
        let mut prefs = Appearance::from_path(Some(path.clone()));
        assert_eq!(prefs.theme, Theme::Light);
        assert!(!path.exists());
        fs::write(&path, [0xff; 8])?;
        assert_eq!(
            Appearance::from_path(Some(path.clone())).theme,
            Theme::Light
        );
        prefs.select(&ctx, Theme::Amoled);
        assert_eq!(read_theme(&path), Some(Theme::Amoled));
        fs::remove_file(&path)?;
        fs::create_dir(&path)?;
        prefs.select(&ctx, Theme::Dark);
        assert!(
            prefs.unsaved && prefs.theme == Theme::Dark && ctx.global_style().visuals.dark_mode
        );
        assert!(path.is_dir());
        Ok(())
    }
}
