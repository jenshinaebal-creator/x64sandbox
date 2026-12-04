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
    view_->setLineWrapMode(QPlainTextEdit::NoWrap);
    view_->setObjectName("monoView");
    layout->addWidget(view_, 1);
}

void ConsoleTab::append(const QString& level, const QString& text)
{
    QString color = "#9fb0c4";
    if (level == "error") color = "#e06c75";
    else if (level == "warn") color = "#e5c07b";
    else if (level == "ok") color = "#98c379";
    else if (level == "mcp") color = "#c678dd";
    else if (level == "api") color = "#61afef";

    auto* sb = view_->verticalScrollBar();
    bool atBottom = sb->value() >= sb->maximum() - 4;
    QString stamp = QTime::currentTime().toString("HH:mm:ss.zzz");
    QString line = QString("<span style=\"color:#55606e\">%1</span> "
                           "<span style=\"color:%2\">[%3]</span> %4")
                       .arg(stamp, color, level.toUpper(),
                            text.toHtmlEscaped().replace("\n", "<br>"));
    view_->appendHtml(line);
    if (atBottom) sb->setValue(sb->maximum());
}

void ConsoleTab::clearAll()
{
    view_->clear();
}
