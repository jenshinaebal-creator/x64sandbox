#include "gui/console_tab.h"

#include <QHBoxLayout>
#include <QLabel>
#include <QPlainTextEdit>
#include <QPushButton>
#include <QScrollBar>
#include <QTime>
#include <QVBoxLayout>

ConsoleTab::ConsoleTab(QWidget* parent) : QWidget(parent)
{
    auto* layout = new QVBoxLayout(this);
    layout->setContentsMargins(6, 6, 6, 6);

    auto* bar = new QHBoxLayout;
    auto* title = new QLabel("Runtime log", this);
    title->setObjectName("sectionLabel");
    bar->addWidget(title);
    bar->addStretch();
    auto* clear = new QPushButton("Clear", this);
    connect(clear, &QPushButton::clicked, this, &ConsoleTab::clearAll);
    bar->addWidget(clear);
    layout->addLayout(bar);

    view_ = new QPlainTextEdit(this);
    view_->setReadOnly(true);
    view_->setMaximumBlockCount(30000);
    // Read-only log views must not accumulate undo history: Qt keeps removed
    // blocks alive in the undo stack and grows without bound at high trace rates.
    view_->setUndoRedoEnabled(false);
    view_->setLineWrapMode(QPlainTextEdit::NoWrap);
    view_->setObjectName("monoView");
    layout->addWidget(view_, 1);
}

void ConsoleTab::append(const QString& level, const QString& text)
{
    QString color = light_ ? "#465565" : "#9fb0c4";
    if (level == "error") color = light_ ? "#b3261e" : "#e06c75";
    else if (level == "warn") color = light_ ? "#8a6d00" : "#e5c07b";
    else if (level == "ok") color = light_ ? "#2e7d32" : "#98c379";
    else if (level == "mcp") color = light_ ? "#7b3fa0" : "#c678dd";
    else if (level == "api") color = light_ ? "#1f6fb2" : "#61afef";
    else if (level == "analysis") color = light_ ? "#0f7b8a" : "#56b6c2";

    auto* sb = view_->verticalScrollBar();
    bool atBottom = sb->value() >= sb->maximum() - 4;
    QString stamp = QTime::currentTime().toString("HH:mm:ss.zzz");
    QString line = QString("<span style=\"color:%1\">%2</span> "
                           "<span style=\"color:%3\">[%4]</span> %5")
                       .arg(light_ ? "#7b8797" : "#55606e", stamp, color, level.toUpper(),
                            text.toHtmlEscaped().replace("\n", "<br>"));
    view_->appendHtml(line);
    if (atBottom) sb->setValue(sb->maximum());
}

void ConsoleTab::setLightTheme(bool light)
{
    light_ = light;
}

void ConsoleTab::clearAll()
{
    view_->clear();
}
