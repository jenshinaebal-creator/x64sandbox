#include "gui/command_palette.h"

#include <QAbstractItemView>
#include <QColor>
#include <QGuiApplication>
#include <QHBoxLayout>
#include <QKeyEvent>
#include <QLabel>
#include <QLineEdit>
#include <QListWidget>
#include <QListWidgetItem>
#include <QScreen>
#include <QSize>
#include <QStyle>
#include <QTimer>
#include <QVBoxLayout>

#include <algorithm>

namespace {

// A first-character position farther than this into the haystack is never a
// useful anchor: it only adds noise to the ranking.
constexpr qsizetype kMaxStartOffsets = 16;

bool isWordStart(const QString& text, qsizetype position)
{
    if (position <= 0) return true;
    const QChar previous = text.at(position - 1);
    return previous.isSpace() || previous == QLatin1Char('-') ||
           previous == QLatin1Char('_') || previous == QLatin1Char('/') ||
           previous == QLatin1Char('.') || previous == QLatin1Char(':');
}

int scoreFromStart(const QString& query, const QString& haystack, qsizetype titleLength,
                   qsizetype start)
{
    int score = 0;
    qsizetype cursor = start;
    qsizetype previous = -2;
    for (qsizetype i = 0; i < query.size(); ++i) {
        const qsizetype hit = haystack.indexOf(query.at(i), cursor);
        if (hit < 0) return -1;

        int step = 1;
        if (hit == previous + 1) step += 8;
        if (isWordStart(haystack, hit)) step += 10;
        if (hit < titleLength) step += 2;
        if (previous >= 0) {
            const qsizetype gap = hit - previous - 1;
            if (gap > 0) step -= int(qMin<qsizetype>(gap, 6));
        }

        score += step;
        previous = hit;
        cursor = hit + 1;
    }
    score -= int(qMin<qsizetype>(start, 8));
    return score;
}

// Returns -1 when the query is not a subsequence of "title subtitle".
int scoreCommand(const QString& query, const QString& title, const QString& subtitle)
{
    if (query.isEmpty()) return 0;

    const QString haystack = (title + QLatin1Char(' ') + subtitle).toLower();
    const qsizetype titleLength = title.size();

    QVector<qsizetype> starts;
    qsizetype at = haystack.indexOf(query.at(0));
    while (at >= 0 && starts.size() < kMaxStartOffsets) {
        starts.push_back(at);
        at = haystack.indexOf(query.at(0), at + 1);
    }
    if (starts.isEmpty()) return -1;

    int best = -1;
    for (qsizetype start : starts) {
        const int candidate = scoreFromStart(query, haystack, titleLength, start);
        if (candidate > best) best = candidate;
    }
    return best;
}

} // namespace

CommandPalette::CommandPalette(QWidget* parent) : QDialog(parent)
{
    setObjectName("commandPalette");
    setWindowTitle("Command palette");
    setWindowFlags(Qt::Popup | Qt::FramelessWindowHint);
    setFixedSize(640, 420);

    auto* layout = new QVBoxLayout(this);
    layout->setContentsMargins(12, 12, 12, 12);
    layout->setSpacing(8);

    search_ = new QLineEdit(this);
    search_->setObjectName("paletteSearch");
    search_->setPlaceholderText("Type a command...");
    search_->setClearButtonEnabled(false);
    search_->installEventFilter(this);
    layout->addWidget(search_);

    results_ = new QListWidget(this);
    results_->setObjectName("paletteResults");
    results_->setFrameShape(QFrame::NoFrame);
    results_->setSelectionMode(QAbstractItemView::SingleSelection);
    results_->setHorizontalScrollBarPolicy(Qt::ScrollBarAlwaysOff);
    results_->setVerticalScrollMode(QAbstractItemView::ScrollPerPixel);
    results_->setFocusPolicy(Qt::NoFocus);
    results_->installEventFilter(this);
    layout->addWidget(results_, 1);

    connect(search_, &QLineEdit::textChanged, this, [this](const QString&) {
        refreshResults();
    });
    connect(results_, &QListWidget::itemClicked, this, [this](QListWidgetItem* item) {
        if (item) activateRow(results_->row(item));
    });
    connect(results_, &QListWidget::currentRowChanged, this, [this](int) {
        if (!repopulating_) updateRowHighlight();
    });

    setStyleSheet(QStringLiteral(R"QSS(
        QDialog#commandPalette {
            background: #14181e;
            border: 1px solid #323b46;
        }
        QLineEdit#paletteSearch {
            background: #0b0e12;
            color: #e8eef6;
            border: 1px solid #2f3944;
            border-radius: 5px;
            padding: 9px 12px;
            font-size: 14px;
            selection-background-color: #2f5d7c;
            selection-color: #ffffff;
        }
        QLineEdit#paletteSearch:focus {
            border-color: #4f8fb8;
        }
        QListWidget#paletteResults {
            background: #10141a;
            color: #d7dde6;
            border: 1px solid #232b35;
            border-radius: 4px;
            outline: none;
            padding: 4px;
        }
        QListWidget#paletteResults::item {
            border-radius: 4px;
            padding: 4px 6px;
        }
        QListWidget#paletteResults::item:selected {
            background: #2f5d7c;
            color: #ffffff;
        }
        QListWidget#paletteResults::item:hover {
            background: #1d2631;
        }
        QWidget#paletteRow {
            background: transparent;
        }
        QLabel#paletteRowTitle {
            background: transparent;
            color: #e6edf5;
            font-size: 13px;
            font-weight: 600;
        }
        QLabel#paletteRowSub {
            background: transparent;
            color: #93a6ba;
            font-size: 11px;
        }
        QLabel#paletteRowKey {
            background: transparent;
            color: #7f95aa;
            font-family: "DejaVu Sans Mono", "Consolas", monospace;
            font-size: 11px;
        }
        QLabel#paletteRowTitle[selected="true"] { color: #ffffff; }
        QLabel#paletteRowSub[selected="true"] { color: #d9e7f4; }
        QLabel#paletteRowKey[selected="true"] { color: #eaf3fb; }
    )QSS"));
}

void CommandPalette::setCommands(const QVector<PaletteCommand>& commands)
{
    commands_ = commands;
    refreshResults();
}

void CommandPalette::openPalette()
{
    search_->clear();
    refreshResults();
    centerOnParent();
    show();
    raise();
    activateWindow();
    search_->setFocus(Qt::PopupFocusReason);
    // Some window managers hand focus to the popup after the first show pass.
    QTimer::singleShot(0, this, [this] {
        if (isVisible()) search_->setFocus(Qt::PopupFocusReason);
    });
}

bool CommandPalette::eventFilter(QObject* watched, QEvent* event)
{
    if ((watched == search_ || watched == results_) && event->type() == QEvent::KeyPress) {
        auto* key = static_cast<QKeyEvent*>(event);
        switch (key->key()) {
        case Qt::Key_Escape:
            close();
            return true;
        case Qt::Key_Up:
            moveSelection(-1);
            return true;
        case Qt::Key_Down:
            moveSelection(1);
            return true;
        case Qt::Key_PageUp:
            moveSelection(-5);
            return true;
        case Qt::Key_PageDown:
            moveSelection(5);
            return true;
        case Qt::Key_Return:
        case Qt::Key_Enter:
            activateRow(results_->currentRow());
            return true;
        default:
            break;
        }
    }
    return QDialog::eventFilter(watched, event);
}

void CommandPalette::keyPressEvent(QKeyEvent* event)
{
    switch (event->key()) {
    case Qt::Key_Escape:
        close();
        event->accept();
        return;
    case Qt::Key_Up:
        moveSelection(-1);
        event->accept();
        return;
    case Qt::Key_Down:
        moveSelection(1);
        event->accept();
        return;
    case Qt::Key_Return:
    case Qt::Key_Enter:
        activateRow(results_->currentRow());
        event->accept();
        return;
    default:
        break;
    }
    QDialog::keyPressEvent(event);
}

void CommandPalette::refreshResults()
{
    const QString query = search_ ? search_->text().trimmed().toLower() : QString();

    QVector<int> order;
    if (query.isEmpty()) {
        order.reserve(commands_.size());
        for (int i = 0; i < commands_.size(); ++i) order.push_back(i);
    } else {
        struct Scored {
            int index;
            int score;
            qsizetype titleLength;
        };

        QVector<Scored> scored;
        scored.reserve(commands_.size());
        for (int i = 0; i < commands_.size(); ++i) {
            const PaletteCommand& command = commands_.at(i);
            const int score = scoreCommand(query, command.title, command.subtitle);
            if (score >= 0) scored.push_back({i, score, command.title.size()});
        }

        std::stable_sort(scored.begin(), scored.end(), [](const Scored& a, const Scored& b) {
            if (a.score != b.score) return a.score > b.score;
            if (a.titleLength != b.titleLength) return a.titleLength < b.titleLength;
            return a.index < b.index;
        });

        order.reserve(scored.size());
        for (const Scored& entry : scored) order.push_back(entry.index);
    }

    repopulating_ = true;
    results_->clear();
    for (int index : order) addCommandRow(index);
    if (order.isEmpty()) addPlaceholderRow();
    repopulating_ = false;

    int firstSelectable = -1;
    for (int i = 0; i < results_->count(); ++i) {
        if (results_->item(i)->flags() & Qt::ItemIsEnabled) {
            firstSelectable = i;
            break;
        }
    }
    results_->setCurrentRow(firstSelectable);
    if (firstSelectable >= 0) {
        results_->scrollToItem(results_->item(firstSelectable),
                               QAbstractItemView::PositionAtTop);
    }
    updateRowHighlight();
}

void CommandPalette::addCommandRow(int commandIndex)
{
    const PaletteCommand& command = commands_.at(commandIndex);

    auto* item = new QListWidgetItem(results_);
    item->setData(Qt::UserRole, commandIndex);
    item->setFlags(Qt::ItemIsEnabled | Qt::ItemIsSelectable);
    item->setToolTip(command.subtitle.isEmpty() ? command.title : command.subtitle);

    auto* row = new QWidget(results_);
    row->setObjectName("paletteRow");
    row->setAttribute(Qt::WA_TransparentForMouseEvents, true);

    auto* rowLayout = new QHBoxLayout(row);
    rowLayout->setContentsMargins(8, 5, 10, 5);
    rowLayout->setSpacing(12);

    auto* textColumn = new QVBoxLayout;
    textColumn->setContentsMargins(0, 0, 0, 0);
    textColumn->setSpacing(1);

    auto* titleLabel = new QLabel(command.title, row);
    titleLabel->setObjectName("paletteRowTitle");
    textColumn->addWidget(titleLabel);

    if (!command.subtitle.isEmpty()) {
        auto* subtitleLabel = new QLabel(command.subtitle, row);
        subtitleLabel->setObjectName("paletteRowSub");
        textColumn->addWidget(subtitleLabel);
    }

    rowLayout->addLayout(textColumn, 1);

    if (!command.shortcut.isEmpty()) {
        auto* shortcutLabel = new QLabel(command.shortcut, row);
        shortcutLabel->setObjectName("paletteRowKey");
        rowLayout->addWidget(shortcutLabel, 0, Qt::AlignVCenter | Qt::AlignRight);
    }

    results_->setItemWidget(item, row);
    item->setSizeHint(QSize(0, qMax(46, row->sizeHint().height())));
}

void CommandPalette::addPlaceholderRow()
{
    auto* item = new QListWidgetItem("No matching commands", results_);
    item->setFlags(Qt::NoItemFlags);
    item->setData(Qt::UserRole, -1);
    item->setTextAlignment(Qt::AlignCenter);
    item->setForeground(QColor("#72808f"));
    item->setSizeHint(QSize(0, 46));
}

void CommandPalette::moveSelection(int delta)
{
    const int count = results_->count();
    if (count <= 0 || delta == 0) return;

    int row = results_->currentRow();
    if (row < 0) row = delta > 0 ? -1 : count;

    int candidate = row;
    for (int guard = 0; guard < count; ++guard) {
        candidate += delta;
        if (candidate < 0 || candidate >= count) return;
        QListWidgetItem* item = results_->item(candidate);
        if (item && (item->flags() & Qt::ItemIsEnabled)) {
            results_->setCurrentRow(candidate);
            return;
        }
    }
}

void CommandPalette::activateRow(int row)
{
    if (row < 0 || row >= results_->count()) return;
    QListWidgetItem* item = results_->item(row);
    if (!item || !(item->flags() & Qt::ItemIsEnabled)) return;

    const int index = item->data(Qt::UserRole).toInt();
    if (index < 0 || index >= commands_.size()) return;

    close();
    emit commandChosen(index);
}

void CommandPalette::updateRowHighlight()
{
    const int current = results_->currentRow();
    for (int i = 0; i < results_->count(); ++i) {
        QWidget* row = results_->itemWidget(results_->item(i));
        if (!row) continue;

        const bool selected = (i == current);
        const auto labels = row->findChildren<QLabel*>();
        for (QLabel* label : labels) {
            if (label->property("selected").toBool() == selected) continue;
            label->setProperty("selected", selected);
            label->style()->unpolish(label);
            label->style()->polish(label);
        }
    }
}

void CommandPalette::centerOnParent()
{
    QRect area;
    if (QWidget* anchor = parentWidget()) {
        area = anchor->window()->frameGeometry();
    } else if (QScreen* primary = QGuiApplication::primaryScreen()) {
        area = primary->availableGeometry();
    }
    if (area.isEmpty()) {
        if (QScreen* current = screen()) area = current->availableGeometry();
    }
    if (area.isEmpty()) return;

    const QPoint center = area.center();
    move(center.x() - width() / 2, center.y() - height() / 2);
}
