#include "gui/theme.h"

#include <QApplication>

namespace theme {
namespace {

const char* kDark = R"QSS(
QMainWindow, QWidget { background: #12151a; color: #d7dde6; }
QMainWindow::separator { background: #232b35; width: 1px; height: 1px; }
QDialog, QMenu { background: #171c23; }
QMenuBar { background: #151920; color: #d7dde6; border-bottom: 1px solid #232b35; }
QMenuBar::item { padding: 5px 10px; background: transparent; }
QMenuBar::item:selected { background: #262d37; border-radius: 3px; }
QMenu { background: #1b2028; border: 1px solid #2c343f; padding: 4px; }
QMenu::item { padding: 6px 22px 6px 14px; border-radius: 3px; }
QMenu::item:selected { background: #2b3440; }
QMenu::item:disabled { color: #5f6a79; }
QMenu::separator { height: 1px; background: #2a323d; margin: 5px 8px; }
QToolBar { background: #151920; border-bottom: 1px solid #262e38; spacing: 6px; padding: 5px 6px; }
QToolBar::separator { background: #2a323d; width: 1px; margin: 4px 6px; }
QToolButton { background: #212831; border: 1px solid #303946; padding: 5px 12px; border-radius: 4px; color: #d7dde6; }
QToolButton:hover { background: #2b3440; border-color: #3d4a5a; }
QToolButton:pressed { background: #1b222b; }
QToolButton:checked { background: #2d5f80; border-color: #58a3d0; color: #f0f8ff; }
QToolButton:disabled { color: #5c6675; background: #1a1f26; border-color: #242c36; }
QTabWidget::pane { border: 1px solid #262e38; background: #0f1217; top: -1px; }
QTabBar::tab { background: #1a1f27; color: #aab4c2; padding: 7px 16px; border: 1px solid #242c36; border-bottom: none; margin-right: 1px; }
QTabBar::tab:selected { background: #0f1217; color: #8fd3ff; border-top: 2px solid #58a3d0; }
QTabBar::tab:hover:!selected { background: #222933; color: #d7dde6; }
QPlainTextEdit, QTextEdit { background: #0c0f13; color: #d7dde6; border: 1px solid #232b35; selection-background-color: #274156; selection-color: #ffffff; }
QPlainTextEdit#monoView, QTableWidget#monoTable, QLineEdit, QSpinBox, QComboBox {
    background: #0c0f13; color: #d7dde6; border: 1px solid #232b35;
    font-family: "DejaVu Sans Mono", "Consolas", monospace; font-size: 11px;
}
QLineEdit { padding: 4px 7px; border-radius: 4px; }
QLineEdit:focus, QComboBox:focus { border-color: #3f78a0; }
QComboBox { padding: 3px 8px; min-height: 20px; }
QComboBox::drop-down { border: none; width: 18px; }
QComboBox QAbstractItemView { background: #171c23; color: #d7dde6; border: 1px solid #2c343f; selection-background-color: #274156; }
QHeaderView::section { background: #1a2028; color: #9fb0c4; border: none; border-right: 1px solid #232b35; padding: 6px; font-weight: 600; }
QTableWidget { gridline-color: #1c232c; selection-background-color: #274156; alternate-background-color: #141920; }
QTableWidget::item { padding: 3px 5px; }
QListWidget { background: #10141a; border: 1px solid #2a323d; outline: none; }
QListWidget::item { padding: 8px 10px; border-bottom: 1px solid #1b222b; }
QListWidget::item:selected { background: #24435c; color: #ffffff; }
QListWidget::item:hover:!selected { background: #1c242e; }
QPushButton { background: #212831; border: 1px solid #313a46; padding: 5px 12px; border-radius: 4px; color: #d7dde6; }
QPushButton:hover { background: #2d3642; border-color: #3f4c5d; }
QPushButton:pressed { background: #1a2028; }
QPushButton:disabled { color: #5c6675; background: #1a1f26; }
QPushButton#accentButton { background: #2d5f80; border-color: #4a91bb; color: #f2f9ff; }
QPushButton#accentButton:hover { background: #356e94; }
QWidget#analysisCard { background: #171b21; border: 1px solid #262e38; border-radius: 6px; }
QCheckBox { spacing: 7px; }
QCheckBox::indicator { width: 14px; height: 14px; border-radius: 3px; border: 1px solid #3a4553; background: #0c0f13; }
QCheckBox::indicator:checked { background: #3f78a0; border-color: #58a3d0; }
QGroupBox { border: 1px solid #262e38; border-radius: 6px; margin-top: 16px; padding-top: 8px; }
QGroupBox::title { subcontrol-origin: margin; left: 10px; padding: 0 5px; color: #8fa3b8; font-weight: 600; }
QLabel { background: transparent; }
QLabel#monoLabel, QLabel#statsLabel, QLabel#fileLabel { font-family: "DejaVu Sans Mono", monospace; color: #9fb0c4; }
QLabel#stateLabel { font-family: "DejaVu Sans Mono", monospace; font-weight: bold; color: #8fd3ff; }
QLabel#hintLabel { color: #6f7c8c; }
QLabel#sectionLabel { color: #8fa3b8; font-weight: bold; }
QLabel#chipLabel { background: #1a2028; border: 1px solid #2a323d; border-radius: 9px; padding: 2px 9px; color: #9fb0c4; font-family: "DejaVu Sans Mono", monospace; font-size: 10px; }
QLabel#hashLabel { color: #6f7c8c; font-family: "DejaVu Sans Mono", monospace; font-size: 10px; }
QStatusBar { background: #151920; border-top: 1px solid #262e38; }
QStatusBar::item { border: none; }
QSplitter::handle { background: #232b35; }
QSplitter::handle:hover { background: #33404e; }
QScrollBar:vertical { background: #10141a; width: 11px; margin: 0; }
QScrollBar::handle:vertical { background: #2e3845; min-height: 24px; border-radius: 5px; }
QScrollBar::handle:vertical:hover { background: #3d4a5a; }
QScrollBar:horizontal { background: #10141a; height: 11px; margin: 0; }
QScrollBar::handle:horizontal { background: #2e3845; min-width: 24px; border-radius: 5px; }
QScrollBar::handle:horizontal:hover { background: #3d4a5a; }
QScrollBar::add-line, QScrollBar::sub-line { width: 0; height: 0; }
QScrollBar::add-page, QScrollBar::sub-page { background: transparent; }
QToolTip { background: #1e2530; color: #d7dde6; border: 1px solid #3a4553; padding: 4px 6px; }
QProgressBar { background: #0c0f13; border: 1px solid #232b35; border-radius: 4px; text-align: center; color: #d7dde6; }
QProgressBar::chunk { background: #2d5f80; border-radius: 3px; }
)QSS";

const char* kLight = R"QSS(
QMainWindow, QWidget { background: #eef1f5; color: #1d242e; }
QMainWindow::separator { background: #d4dae2; width: 1px; height: 1px; }
QDialog, QMenu { background: #ffffff; }
QMenuBar { background: #f7f9fb; color: #1d242e; border-bottom: 1px solid #d9dfe7; }
QMenuBar::item { padding: 5px 10px; background: transparent; }
QMenuBar::item:selected { background: #e2e9f1; border-radius: 3px; }
QMenu { background: #ffffff; border: 1px solid #d4dae2; padding: 4px; }
QMenu::item { padding: 6px 22px 6px 14px; border-radius: 3px; }
QMenu::item:selected { background: #dcebfa; }
QMenu::item:disabled { color: #9aa6b5; }
QMenu::separator { height: 1px; background: #e3e8ef; margin: 5px 8px; }
QToolBar { background: #f7f9fb; border-bottom: 1px solid #d9dfe7; spacing: 6px; padding: 5px 6px; }
QToolBar::separator { background: #d4dae2; width: 1px; margin: 4px 6px; }
QToolButton { background: #ffffff; border: 1px solid #ccd4de; padding: 5px 12px; border-radius: 4px; color: #1d242e; }
QToolButton:hover { background: #eaf1f8; border-color: #aebbc9; }
QToolButton:pressed { background: #dfe8f2; }
QToolButton:checked { background: #cfe6ff; border-color: #5b9bd5; color: #0d3b66; }
QToolButton:disabled { color: #9aa6b5; background: #f2f4f7; border-color: #e0e5ec; }
QTabWidget::pane { border: 1px solid #d4dae2; background: #ffffff; top: -1px; }
QTabBar::tab { background: #e8ecf2; color: #4c5968; padding: 7px 16px; border: 1px solid #d4dae2; border-bottom: none; margin-right: 1px; }
QTabBar::tab:selected { background: #ffffff; color: #155b96; border-top: 2px solid #2d7fc1; }
QTabBar::tab:hover:!selected { background: #f0f4f9; color: #1d242e; }
QPlainTextEdit, QTextEdit { background: #fbfcfd; color: #1d242e; border: 1px solid #d4dae2; selection-background-color: #cfe6ff; selection-color: #0b1c2c; }
QPlainTextEdit#monoView, QTableWidget#monoTable, QLineEdit, QSpinBox, QComboBox {
    background: #ffffff; color: #1d242e; border: 1px solid #ccd4de;
    font-family: "DejaVu Sans Mono", "Consolas", monospace; font-size: 11px;
}
QLineEdit { padding: 4px 7px; border-radius: 4px; }
QLineEdit:focus, QComboBox:focus { border-color: #2d7fc1; }
QComboBox { padding: 3px 8px; min-height: 20px; }
QComboBox::drop-down { border: none; width: 18px; }
QComboBox QAbstractItemView { background: #ffffff; color: #1d242e; border: 1px solid #d4dae2; selection-background-color: #dcebfa; }
QHeaderView::section { background: #eef2f7; color: #465565; border: none; border-right: 1px solid #dde3ea; padding: 6px; font-weight: 600; }
QTableWidget { gridline-color: #e3e8ef; selection-background-color: #dcebfa; selection-color: #0b1c2c; alternate-background-color: #f8fafc; }
QTableWidget::item { padding: 3px 5px; }
QListWidget { background: #ffffff; border: 1px solid #d4dae2; outline: none; }
QListWidget::item { padding: 8px 10px; border-bottom: 1px solid #eef2f7; }
QListWidget::item:selected { background: #dcebfa; color: #0d3b66; }
QListWidget::item:hover:!selected { background: #f2f6fa; }
QPushButton { background: #ffffff; border: 1px solid #ccd4de; padding: 5px 12px; border-radius: 4px; color: #1d242e; }
QPushButton:hover { background: #eaf1f8; border-color: #aebbc9; }
QPushButton:pressed { background: #dfe8f2; }
QPushButton:disabled { color: #9aa6b5; background: #f2f4f7; }
QPushButton#accentButton { background: #2d7fc1; border-color: #236aa3; color: #ffffff; }
QPushButton#accentButton:hover { background: #348cd3; }
QWidget#analysisCard { background: #ffffff; border: 1px solid #d4dae2; border-radius: 6px; }
QCheckBox { spacing: 7px; }
QCheckBox::indicator { width: 14px; height: 14px; border-radius: 3px; border: 1px solid #aebbc9; background: #ffffff; }
QCheckBox::indicator:checked { background: #2d7fc1; border-color: #236aa3; }
QGroupBox { border: 1px solid #d4dae2; border-radius: 6px; margin-top: 16px; padding-top: 8px; }
QGroupBox::title { subcontrol-origin: margin; left: 10px; padding: 0 5px; color: #465565; font-weight: 600; }
QLabel { background: transparent; }
QLabel#monoLabel, QLabel#statsLabel, QLabel#fileLabel { font-family: "DejaVu Sans Mono", monospace; color: #465565; }
QLabel#stateLabel { font-family: "DejaVu Sans Mono", monospace; font-weight: bold; color: #155b96; }
QLabel#hintLabel { color: #7b8797; }
QLabel#sectionLabel { color: #465565; font-weight: bold; }
QLabel#chipLabel { background: #f1f5f9; border: 1px solid #d4dae2; border-radius: 9px; padding: 2px 9px; color: #465565; font-family: "DejaVu Sans Mono", monospace; font-size: 10px; }
QLabel#hashLabel { color: #7b8797; font-family: "DejaVu Sans Mono", monospace; font-size: 10px; }
QStatusBar { background: #f7f9fb; border-top: 1px solid #d9dfe7; }
QStatusBar::item { border: none; }
QSplitter::handle { background: #d4dae2; }
QSplitter::handle:hover { background: #aebbc9; }
QScrollBar:vertical { background: #f2f5f9; width: 11px; margin: 0; }
QScrollBar::handle:vertical { background: #c3ccd7; min-height: 24px; border-radius: 5px; }
QScrollBar::handle:vertical:hover { background: #aebbc9; }
QScrollBar:horizontal { background: #f2f5f9; height: 11px; margin: 0; }
QScrollBar::handle:horizontal { background: #c3ccd7; min-width: 24px; border-radius: 5px; }
QScrollBar::handle:horizontal:hover { background: #aebbc9; }
QScrollBar::add-line, QScrollBar::sub-line { width: 0; height: 0; }
QScrollBar::add-page, QScrollBar::sub-page { background: transparent; }
QToolTip { background: #ffffff; color: #1d242e; border: 1px solid #ccd4de; padding: 4px 6px; }
QProgressBar { background: #ffffff; border: 1px solid #ccd4de; border-radius: 4px; text-align: center; color: #1d242e; }
QProgressBar::chunk { background: #8dbde4; border-radius: 3px; }
)QSS";

} // namespace

QString styleSheet(Mode mode)
{
    return QString::fromUtf8(mode == Mode::Light ? kLight : kDark);
}

void apply(QApplication& app, Mode mode)
{
    app.setStyleSheet(styleSheet(mode));
}

Mode fromSettingsValue(int value)
{
    return value == 1 ? Mode::Light : Mode::Dark;
}

int toSettingsValue(Mode mode)
{
    return mode == Mode::Light ? 1 : 0;
}

} // namespace theme
