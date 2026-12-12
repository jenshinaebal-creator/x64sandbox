#pragma once

#include <QString>

class QApplication;

namespace theme {

enum class Mode {
    Dark = 0,
    Light = 1,
};

// Full application stylesheet for the requested mode. Kept in one place so
// widgets never carry per-widget color decisions that drift apart.
QString styleSheet(Mode mode);

// Applies the stylesheet to the running application and refreshes the
// transient popups (tooltips, menus) that cache palette-derived colors.
void apply(QApplication& app, Mode mode);

Mode fromSettingsValue(int value);
int toSettingsValue(Mode mode);

} // namespace theme
