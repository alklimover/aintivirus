//! Semantic design token theme system inspired by `oh-my-pi`.
//!
//! Supports live cycling across curated low-fatigue dark themes without restarting.

use ratatui::style::Color;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ThemeId {
    TokyoNight,
    CatppuccinMocha,
    Nord,
    RosePine,
}

#[derive(Debug, Clone, Copy)]
pub struct Theme {
    pub id: ThemeId,
    pub name: &'static str,
    pub slug: &'static str,

    // Core text & semantic colors
    pub accent: Color,
    pub accent_soft: Color,
    pub text: Color,
    pub muted: Color,
    pub dim: Color,

    // Borders & focus rings
    pub border_accent: Color,
    pub border_muted: Color,

    // Surfaces & highlights
    pub surface_bg: Color,
    pub selected_bg: Color,
    pub status_bg: Color,
    pub badge_fg: Color,

    // Status semantics
    pub success: Color,
    pub warning: Color,
    pub error: Color,
    pub critical: Color,
}

impl Theme {
    pub fn from_slug(slug: &str) -> Self {
        match slug {
            "catppuccin" | "catppuccin-mocha" => Self::catppuccin_mocha(),
            "nord" => Self::nord(),
            "rose-pine" | "rosepine" => Self::rose_pine(),
            _ => Self::tokyo_night(),
        }
    }

    pub fn next(self) -> Self {
        match self.id {
            ThemeId::TokyoNight => Self::catppuccin_mocha(),
            ThemeId::CatppuccinMocha => Self::nord(),
            ThemeId::Nord => Self::rose_pine(),
            ThemeId::RosePine => Self::tokyo_night(),
        }
    }

    pub const fn tokyo_night() -> Self {
        Self {
            id: ThemeId::TokyoNight,
            name: "Tokyo Night",
            slug: "tokyo-night",
            accent: Color::Rgb(122, 162, 247), // soft electric blue
            accent_soft: Color::Rgb(125, 207, 255), // cyan glow
            text: Color::Rgb(192, 202, 245),
            muted: Color::Rgb(130, 144, 184),
            dim: Color::Rgb(86, 95, 137),
            border_accent: Color::Rgb(122, 162, 247),
            border_muted: Color::Rgb(59, 66, 97),
            surface_bg: Color::Rgb(26, 27, 38),
            selected_bg: Color::Rgb(41, 46, 66),
            status_bg: Color::Rgb(22, 22, 30),
            badge_fg: Color::Rgb(21, 22, 30),
            success: Color::Rgb(158, 206, 106),
            warning: Color::Rgb(224, 175, 104),
            error: Color::Rgb(255, 158, 100),
            critical: Color::Rgb(247, 118, 142),
        }
    }

    pub const fn catppuccin_mocha() -> Self {
        Self {
            id: ThemeId::CatppuccinMocha,
            name: "Catppuccin Mocha",
            slug: "catppuccin",
            accent: Color::Rgb(203, 166, 247),      // mauve
            accent_soft: Color::Rgb(137, 220, 235), // sky
            text: Color::Rgb(205, 214, 244),
            muted: Color::Rgb(166, 173, 200),
            dim: Color::Rgb(108, 112, 134),
            border_accent: Color::Rgb(203, 166, 247),
            border_muted: Color::Rgb(69, 71, 90),
            surface_bg: Color::Rgb(30, 30, 46),
            selected_bg: Color::Rgb(49, 50, 68),
            status_bg: Color::Rgb(24, 24, 37),
            badge_fg: Color::Rgb(24, 24, 37),
            success: Color::Rgb(166, 227, 161),
            warning: Color::Rgb(249, 226, 175),
            error: Color::Rgb(250, 179, 135),
            critical: Color::Rgb(243, 139, 168),
        }
    }

    pub const fn nord() -> Self {
        Self {
            id: ThemeId::Nord,
            name: "Nord",
            slug: "nord",
            accent: Color::Rgb(136, 192, 208),      // frost
            accent_soft: Color::Rgb(143, 188, 187), // glacier
            text: Color::Rgb(236, 239, 244),
            muted: Color::Rgb(165, 177, 194),
            dim: Color::Rgb(97, 110, 136),
            border_accent: Color::Rgb(136, 192, 208),
            border_muted: Color::Rgb(67, 76, 94),
            surface_bg: Color::Rgb(46, 52, 64),
            selected_bg: Color::Rgb(59, 66, 82),
            status_bg: Color::Rgb(36, 41, 51),
            badge_fg: Color::Rgb(46, 52, 64),
            success: Color::Rgb(163, 190, 140),
            warning: Color::Rgb(235, 203, 139),
            error: Color::Rgb(208, 135, 112),
            critical: Color::Rgb(191, 97, 106),
        }
    }

    pub const fn rose_pine() -> Self {
        Self {
            id: ThemeId::RosePine,
            name: "Rosé Pine",
            slug: "rose-pine",
            accent: Color::Rgb(196, 167, 231),      // iris
            accent_soft: Color::Rgb(156, 207, 216), // foam
            text: Color::Rgb(224, 222, 244),
            muted: Color::Rgb(144, 140, 170),
            dim: Color::Rgb(110, 106, 134),
            border_accent: Color::Rgb(196, 167, 231),
            border_muted: Color::Rgb(64, 61, 82),
            surface_bg: Color::Rgb(25, 23, 36),
            selected_bg: Color::Rgb(38, 35, 58),
            status_bg: Color::Rgb(20, 18, 30),
            badge_fg: Color::Rgb(25, 23, 36),
            success: Color::Rgb(156, 207, 216),
            warning: Color::Rgb(246, 193, 119),
            error: Color::Rgb(234, 154, 151),
            critical: Color::Rgb(235, 111, 146),
        }
    }
}

/// Braille spinner frames for smooth low-CPU progress animation.
pub const SPINNER_FRAMES: &[&str] = &["⠋", "⠙", "⠹", "⠸", "⠼", "⠴", "⠦", "⠧", "⠇", "⠏"];
