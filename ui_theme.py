from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True)
class AccentTheme:
    key: str
    name: str
    hex: str
    hover_hex: str
    pressed_hex: str
    soft_bg: str
    soft_border: str
    on_accent_text: str


ACCENT_THEMES: tuple[AccentTheme, ...] = (
    AccentTheme(
        key="emerald",
        name="Emerald Green",
        hex="#00E676",
        hover_hex="#33EB91",
        pressed_hex="#00C853",
        soft_bg="rgba(0, 230, 118, 0.14)",
        soft_border="rgba(0, 230, 118, 0.45)",
        on_accent_text="#06120B",
    ),
    AccentTheme(
        key="purple",
        name="Electric Purple",
        hex="#A855F7",
        hover_hex="#B975F9",
        pressed_hex="#9333EA",
        soft_bg="rgba(168, 85, 247, 0.16)",
        soft_border="rgba(168, 85, 247, 0.50)",
        on_accent_text="#FFFFFF",
    ),
    AccentTheme(
        key="orange",
        name="Neon Orange",
        hex="#FF6D00",
        hover_hex="#FF8A33",
        pressed_hex="#E65100",
        soft_bg="rgba(255, 109, 0, 0.16)",
        soft_border="rgba(255, 109, 0, 0.50)",
        on_accent_text="#FFFFFF",
    ),
    AccentTheme(
        key="cyan",
        name="Cyber Cyan",
        hex="#06B6D4",
        hover_hex="#22D3EE",
        pressed_hex="#0891B2",
        soft_bg="rgba(6, 182, 212, 0.15)",
        soft_border="rgba(6, 182, 212, 0.48)",
        on_accent_text="#041318",
    ),
    AccentTheme(
        key="gold",
        name="Solar Gold",
        hex="#FACC15",
        hover_hex="#FDE047",
        pressed_hex="#EAB308",
        soft_bg="rgba(250, 204, 21, 0.15)",
        soft_border="rgba(250, 204, 21, 0.48)",
        on_accent_text="#141103",
    ),
)

THEME_BY_KEY: dict[str, AccentTheme] = {t.key: t for t in ACCENT_THEMES}

LOG_TAG_COLORS: dict[str, str] = {
    "INFO": "#CBD5E1",
    "ADB": "#38BDF8",
    "TARGET": "#C084FC",
    "ARCH": "#FACC15",
    "DUMP": "#FB923C",
    "SUCCESS": "#00E676",
    "ERROR": "#F87171",
}


def build_stylesheet(theme: AccentTheme) -> str:
    return f"""
    QMainWindow, QWidget#RootWindow {{
        background-color: #080C14;
        color: #E2E8F0;
        font-family: "Segoe UI", "Inter", sans-serif;
    }}

    QFrame#Card {{
        background-color: #0F1523;
        border: 1px solid #1E293B;
        border-radius: 12px;
    }}
    QFrame#Card:hover {{
        border: 1px solid {theme.soft_border};
    }}

    QFrame#ConsoleCard {{
        background-color: #0F1523;
        border: 1px solid #1E293B;
        border-radius: 12px;
    }}

    QLabel#AppTitle {{
        color: #F8FAFC;
        font-size: 21px;
        font-weight: 700;
        letter-spacing: 0.8px;
    }}
    QLabel#AppSubtitle {{
        color: #94A3B8;
        font-size: 12px;
    }}
    QLabel#HeaderBadge {{
        background-color: {theme.soft_bg};
        color: {theme.hex};
        border: 1px solid {theme.soft_border};
        border-radius: 6px;
        padding: 3px 9px;
        font-size: 10px;
        font-weight: 700;
        letter-spacing: 0.7px;
    }}

    QLabel#SectionHeader {{
        color: #94A3B8;
        font-size: 11px;
        font-weight: 700;
        letter-spacing: 0.9px;
    }}

    QLabel#StatusPillDetected {{
        background-color: {theme.soft_bg};
        color: {theme.hex};
        border: 1px solid {theme.soft_border};
        border-radius: 9px;
        padding: 2px 9px;
        font-size: 10px;
        font-weight: 700;
        letter-spacing: 0.6px;
    }}
    QLabel#StatusPillManual {{
        background-color: rgba(148, 163, 184, 0.12);
        color: #CBD5E1;
        border: 1px solid rgba(148, 163, 184, 0.28);
        border-radius: 9px;
        padding: 2px 9px;
        font-size: 10px;
        font-weight: 700;
        letter-spacing: 0.6px;
    }}
    QLabel#ArchBadge {{
        background-color: {theme.soft_bg};
        color: {theme.hex};
        border: 1px solid {theme.soft_border};
        border-radius: 9px;
        padding: 2px 10px;
        font-size: 10px;
        font-weight: 700;
        letter-spacing: 0.6px;
    }}
    QLabel#ArchBadgeMuted {{
        background-color: rgba(100, 116, 139, 0.14);
        color: #94A3B8;
        border: 1px solid rgba(100, 116, 139, 0.30);
        border-radius: 9px;
        padding: 2px 10px;
        font-size: 10px;
        font-weight: 700;
        letter-spacing: 0.6px;
    }}

    QComboBox, QLineEdit {{
        background-color: #161F31;
        color: #F1F5F9;
        border: 1px solid #26334D;
        border-radius: 8px;
        padding: 8px 12px;
        font-family: "Cascadia Mono", "Consolas", monospace;
        font-size: 12px;
        selection-background-color: {theme.hex};
        selection-color: {theme.on_accent_text};
    }}
    QComboBox:hover, QLineEdit:hover {{
        border: 1px solid #3B4E73;
    }}
    QComboBox:focus, QLineEdit:focus {{
        border: 1px solid {theme.hex};
    }}
    QComboBox::drop-down {{
        subcontrol-origin: padding;
        subcontrol-position: top right;
        width: 30px;
        border-left: 1px solid #26334D;
        border-top-right-radius: 8px;
        border-bottom-right-radius: 8px;
        background-color: #1B263B;
    }}
    QComboBox QAbstractItemView {{
        background-color: #111827;
        color: #E2E8F0;
        border: 1px solid {theme.soft_border};
        selection-background-color: {theme.soft_bg};
        selection-color: {theme.hex};
        outline: 0;
        padding: 4px;
    }}

    QPushButton#ActionPrimary {{
        background-color: {theme.hex};
        color: {theme.on_accent_text};
        border: none;
        border-radius: 9px;
        padding: 12px 18px;
        font-size: 13px;
        font-weight: 700;
        letter-spacing: 1.0px;
    }}
    QPushButton#ActionPrimary:hover {{
        background-color: {theme.hover_hex};
    }}
    QPushButton#ActionPrimary:pressed {{
        background-color: {theme.pressed_hex};
    }}
    QPushButton#ActionPrimary:disabled {{
        background-color: #1E293B;
        color: #64748B;
    }}

    QPushButton#SecondaryBtn {{
        background-color: #161F31;
        color: #E2E8F0;
        border: 1px solid #26334D;
        border-radius: 8px;
        padding: 9px 14px;
        font-size: 11px;
        font-weight: 700;
        letter-spacing: 0.7px;
    }}
    QPushButton#SecondaryBtn:hover {{
        background-color: #1D2940;
        border: 1px solid {theme.soft_border};
        color: #FFFFFF;
    }}
    QPushButton#SecondaryBtn:pressed {{
        background-color: #131B2B;
    }}
    QPushButton#SecondaryBtn:disabled {{
        background-color: #111827;
        color: #475569;
        border: 1px solid #1E293B;
    }}

    QPushButton#UtilityBtn {{
        background-color: #161F31;
        color: {theme.hex};
        border: 1px solid {theme.soft_border};
        border-radius: 8px;
        padding: 8px 14px;
        font-size: 11px;
        font-weight: 700;
        letter-spacing: 0.6px;
    }}
    QPushButton#UtilityBtn:hover {{
        background-color: {theme.soft_bg};
        border: 1px solid {theme.hex};
    }}
    QPushButton#UtilityBtn:disabled {{
        color: #475569;
        border: 1px solid #1E293B;
        background-color: #111827;
    }}

    QPushButton#LinkToggle {{
        background-color: transparent;
        color: #94A3B8;
        border: none;
        padding: 2px 0px;
        font-size: 11px;
        font-weight: 600;
        text-align: left;
    }}
    QPushButton#LinkToggle:hover {{
        color: {theme.hex};
    }}

    QPushButton#MiniBtn {{
        background-color: #161F31;
        color: #CBD5E1;
        border: 1px solid #26334D;
        border-radius: 6px;
        padding: 4px 10px;
        font-size: 10px;
        font-weight: 700;
        letter-spacing: 0.6px;
    }}
    QPushButton#MiniBtn:hover {{
        border: 1px solid {theme.soft_border};
        color: {theme.hex};
    }}

    QProgressBar#DumpProgress {{
        background-color: #121A2B;
        border: 1px solid {theme.soft_border};
        border-radius: 9px;
        text-align: center;
        color: #FFFFFF;
        font-size: 12px;
        font-weight: 700;
        letter-spacing: 0.8px;
        min-height: 42px;
    }}
    QProgressBar#DumpProgress::chunk {{
        background-color: {theme.hex};
        border-radius: 8px;
    }}

    QLabel#ConsoleStateLabel {{
        color: #E2E8F0;
        font-size: 11px;
        font-weight: 700;
        letter-spacing: 0.9px;
    }}
    QLabel#ToggleLabel {{
        color: #94A3B8;
        font-size: 10px;
        font-weight: 700;
        letter-spacing: 0.6px;
    }}

    QTextEdit#TerminalLog {{
        background-color: #05070C;
        color: #E2E8F0;
        border: 1px solid #1A2233;
        border-radius: 8px;
        padding: 10px;
        font-family: "Cascadia Mono", "Consolas", monospace;
        font-size: 11.5px;
        selection-background-color: {theme.soft_bg};
    }}

    QScrollBar:vertical {{
        background: #080B12;
        width: 9px;
        margin: 2px;
        border-radius: 4px;
    }}
    QScrollBar::handle:vertical {{
        background: #27344E;
        min-height: 26px;
        border-radius: 4px;
    }}
    QScrollBar::handle:vertical:hover {{
        background: {theme.hex};
    }}
    QScrollBar::add-line:vertical, QScrollBar::sub-line:vertical {{
        height: 0px;
    }}
    """
