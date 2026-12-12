#include "gui/ioc_panel.h"

#include <QAction>
#include <QClipboard>
#include <QComboBox>
#include <QFile>
#include <QFileDialog>
#include <QFileInfo>
#include <QFont>
#include <QGuiApplication>
#include <QHBoxLayout>
#include <QHeaderView>
#include <QLabel>
#include <QLineEdit>
#include <QMenu>
#include <QPushButton>
#include <QSignalBlocker>
#include <QTableWidget>
#include <QTextStream>
#include <QTimer>
#include <QVBoxLayout>

namespace {

constexpr int kMaxRows = 5000;
constexpr int kRebuildDelayMs = 100;

QString formatAddress(quint64 address)
{
    return QStringLiteral("0x") +
           QString("%1").arg(address, 16, 16, QChar('0')).toUpper();
}

QString effectiveKind(const IocRecord& record)
{
    return record.kind.isEmpty() ? QStringLiteral("other") : record.kind;
}

QString csvField(QString field)
{
    if (!field.contains(',') && !field.contains('"') && !field.contains('\n') &&
        !field.contains('\r'))
        return field;
    field.replace("\"", "\"\"");
    return '"' + field + '"';
}

QString csvLine(const IocRecord& record)
{
    QStringList fields;
    fields << csvField(effectiveKind(record));
    fields << csvField(record.value);
    fields << csvField(formatAddress(record.addr));
    fields << QString::number(record.hits);
    return fields.join(',');
}

} // namespace

IocPanel::IocPanel(QWidget* parent) : QWidget(parent)
{
    setObjectName("iocPanel");

    auto* layout = new QVBoxLayout(this);
    layout->setContentsMargins(6, 6, 6, 6);

    auto* bar = new QHBoxLayout;

    kindFilter_ = new QComboBox(this);
    kindFilter_->setObjectName("iocKindFilter");
    kindFilter_->addItem("All");
    kindFilter_->setToolTip("Restrict the table to one indicator kind.");
    connect(kindFilter_, &QComboBox::currentIndexChanged, this,
            [this](int) { scheduleRebuild(); });
    bar->addWidget(kindFilter_);

    filter_ = new QLineEdit(this);
    filter_->setPlaceholderText("Filter by kind or value...");
    connect(filter_, &QLineEdit::textChanged, this,
            [this](const QString&) { scheduleRebuild(); });
    bar->addWidget(filter_, 1);

    auto* copyAll = new QPushButton("Copy all", this);
    copyAll->setToolTip("Copy the visible indicators to the clipboard as CSV.");
    connect(copyAll, &QPushButton::clicked, this, [this] {
        if (visible_.isEmpty()) {
            setStatusText("nothing to copy", "#6f7c8c");
            return;
        }
        QGuiApplication::clipboard()->setText(visibleCsv());
        setStatusText(QString("copied %1 rows").arg(visible_.size()), "#98c379");
    });
    bar->addWidget(copyAll);

    auto* exportButton = new QPushButton("Export CSV...", this);
    exportButton->setToolTip("Write the visible indicators to a CSV file.");
    connect(exportButton, &QPushButton::clicked, this, &IocPanel::exportCsv);
    bar->addWidget(exportButton);

    status_ = new QLabel(this);
    status_->setObjectName("hintLabel");
    bar->addWidget(status_);

    count_ = new QLabel("0 indicators", this);
    bar->addWidget(count_);

    layout->addLayout(bar);

    table_ = new QTableWidget(this);
    table_->setObjectName("monoTable");
    table_->setColumnCount(4);
    table_->setHorizontalHeaderLabels({"Kind", "Value", "Address", "Hits"});
    table_->horizontalHeader()->setSectionResizeMode(0, QHeaderView::ResizeToContents);
    table_->horizontalHeader()->setSectionResizeMode(1, QHeaderView::Stretch);
    table_->horizontalHeader()->setSectionResizeMode(2, QHeaderView::ResizeToContents);
    table_->horizontalHeader()->setSectionResizeMode(3, QHeaderView::ResizeToContents);
    table_->verticalHeader()->setVisible(false);
    table_->setEditTriggers(QAbstractItemView::NoEditTriggers);
    table_->setSelectionBehavior(QAbstractItemView::SelectRows);
    table_->setSelectionMode(QAbstractItemView::SingleSelection);
    table_->setWordWrap(false);

    const QFont mono("DejaVu Sans Mono", 9);
    table_->setFont(mono);
    table_->horizontalHeader()->setFont(mono);
    applyTheme();

    connect(table_, &QTableWidget::cellDoubleClicked, this,
            [this](int row, int) {
                if (row < 0 || row >= visible_.size())
                    return;
                const quint64 address = visible_[row].addr;
                if (address != 0)
                    emit addressActivated(address);
            });
    table_->setContextMenuPolicy(Qt::CustomContextMenu);
    connect(table_, &QTableWidget::customContextMenuRequested, this,
            &IocPanel::showContextMenu);

    layout->addWidget(table_, 1);
}

void IocPanel::setLightTheme(bool light)
{
    light_ = light;
    applyTheme();
}

void IocPanel::applyTheme()
{
    if (!table_) return;
    if (light_) {
        table_->setStyleSheet(
            "QTableWidget#monoTable { background:#ffffff; color:#1d242e;"
            " border:1px solid #d4dae2; gridline-color:#e3e8ef;"
            " selection-background-color:#dcebfa; selection-color:#0b1c2c; }"
            "QTableWidget#monoTable QHeaderView::section { background:#eef2f7;"
            " color:#465565; border:none; padding:5px; }");
    } else {
        table_->setStyleSheet(
            "QTableWidget#monoTable { background:#0c0f13; color:#d7dde6;"
            " border:1px solid #232b35; gridline-color:#1c232c;"
            " selection-background-color:#274156; selection-color:#eaf2fb; }"
            "QTableWidget#monoTable QHeaderView::section { background:#1a2028;"
            " color:#9fb0c4; border:none; padding:5px; }");
    }
}

void IocPanel::setIocs(const QVector<IocRecord>& iocs)
{
    iocs_ = iocs;
    refreshKindFilter();
    setStatusText(QString(), nullptr);
    rebuild();
}

void IocPanel::clearAll()
{
    iocs_.clear();
    visible_.clear();
    refreshKindFilter();
    table_->setRowCount(0);
    count_->setText("0 indicators");
    setStatusText(QString(), nullptr);
}

void IocPanel::refreshKindFilter()
{
    QStringList kinds;
    for (const auto& record : iocs_) {
        const QString kind = effectiveKind(record);
        if (!kinds.contains(kind))
            kinds << kind;
    }
    kinds.sort(Qt::CaseInsensitive);

    const QString previous = kindFilter_->currentText();
    const QSignalBlocker blocker(kindFilter_);
    kindFilter_->clear();
    kindFilter_->addItem(QStringLiteral("All"));
    for (const auto& kind : kinds)
        kindFilter_->addItem(kind);

    const int restored = kindFilter_->findText(previous);
    kindFilter_->setCurrentIndex(restored > 0 ? restored : 0);
}

void IocPanel::scheduleRebuild()
{
    if (rebuildQueued_)
        return;
    rebuildQueued_ = true;
    QTimer::singleShot(kRebuildDelayMs, this, [this] {
        rebuildQueued_ = false;
        rebuild();
    });
}

void IocPanel::rebuild()
{
    const QString needle = filter_->text().trimmed();
    const QString kind = kindFilter_->currentIndex() > 0 ? kindFilter_->currentText()
                                                        : QString();

    visible_.clear();
    visible_.reserve(qMin(iocs_.size(), kMaxRows));

    for (const auto& record : iocs_) {
        if (visible_.size() >= kMaxRows)
            break;
        if (!kind.isEmpty() && effectiveKind(record) != kind)
            continue;
        if (!needle.isEmpty() &&
            !effectiveKind(record).contains(needle, Qt::CaseInsensitive) &&
            !record.value.contains(needle, Qt::CaseInsensitive))
            continue;
        visible_ << record;
    }

    const QFont mono("DejaVu Sans Mono", 9);
    table_->setUpdatesEnabled(false);
    table_->setRowCount(0);
    table_->setRowCount(visible_.size());

    auto makeItem = [&mono](const QString& text) {
        auto* item = new QTableWidgetItem(text);
        item->setFont(mono);
        return item;
    };

    for (int row = 0; row < visible_.size(); ++row) {
        const IocRecord& record = visible_[row];
        table_->setItem(row, 0, makeItem(effectiveKind(record)));

        auto* value = makeItem(record.value);
        value->setToolTip(record.value);
        table_->setItem(row, 1, value);

        table_->setItem(row, 2, makeItem(formatAddress(record.addr)));
        auto* hits = makeItem(QString::number(record.hits));
        hits->setTextAlignment(Qt::AlignRight | Qt::AlignVCenter);
        table_->setItem(row, 3, hits);
    }

    table_->setUpdatesEnabled(true);
    updateCountLabel(visible_.size());
}

void IocPanel::updateCountLabel(int shown)
{
    QString text = QString("%1 indicators").arg(iocs_.size());
    if (shown != iocs_.size())
        text += QString(" (%1 shown)").arg(shown);
    count_->setText(text);
}

void IocPanel::setStatusText(const QString& text, const char* color)
{
    QString tone = color ? QString::fromLatin1(color) : QString();
    if (light_) {
        if (tone == "#98c379") tone = "#2e7d32";
        else if (tone == "#e06c75") tone = "#b3261e";
        else if (tone == "#6f7c8c") tone = "#465565";
    }
    status_->setText(text);
    status_->setStyleSheet(tone.isEmpty() ? QString() : QString("color:%1;").arg(tone));
}

QString IocPanel::visibleCsv() const
{
    QStringList lines;
    lines << QStringLiteral("kind,value,address,hits");
    for (const auto& record : visible_)
        lines << csvLine(record);
    return lines.join('\n');
}

void IocPanel::exportCsv()
{
    if (visible_.isEmpty()) {
        setStatusText("nothing to export", "#6f7c8c");
        return;
    }

    const QString path = QFileDialog::getSaveFileName(
        this, "Export indicators", "iocs.csv",
        "CSV files (*.csv);;All files (*)");
    if (path.isEmpty())
        return;

    QFile file(path);
    if (!file.open(QIODevice::WriteOnly | QIODevice::Text)) {
        setStatusText("export failed: " + file.errorString(), "#e06c75");
        return;
    }

    QTextStream out(&file);
    out << "kind,value,address,hits\n";
    for (const auto& record : visible_)
        out << csvLine(record) << '\n';
    out.flush();

    const bool ok = file.error() == QFileDevice::NoError;
    file.close();

    if (!ok) {
        setStatusText("export failed: " + file.errorString(), "#e06c75");
        return;
    }
    setStatusText(QString("exported %1 rows to %2")
                      .arg(visible_.size())
                      .arg(QFileInfo(path).fileName()),
                  "#98c379");
}

void IocPanel::showContextMenu(const QPoint& pos)
{
    const int row = table_->rowAt(pos.y());
    QMenu menu(this);

    QAction* copyValue = menu.addAction("Copy value");
    copyValue->setEnabled(row >= 0 && row < visible_.size());
    connect(copyValue, &QAction::triggered, this, [this, row] {
        if (row < 0 || row >= visible_.size())
            return;
        QGuiApplication::clipboard()->setText(visible_[row].value);
        setStatusText("copied value", "#98c379");
    });

    QAction* copyRow = menu.addAction("Copy row");
    copyRow->setEnabled(row >= 0 && row < visible_.size());
    connect(copyRow, &QAction::triggered, this, [this, row] {
        if (row < 0 || row >= visible_.size())
            return;
        const IocRecord& record = visible_[row];
        QString line = effectiveKind(record) + '\t' + record.value + '\t' +
                       formatAddress(record.addr) + '\t' +
                       QString::number(record.hits);
        QGuiApplication::clipboard()->setText(line);
        setStatusText("copied row", "#98c379");
    });

    menu.addSeparator();

    QAction* copyVisible = menu.addAction("Copy visible as CSV");
    copyVisible->setEnabled(!visible_.isEmpty());
    connect(copyVisible, &QAction::triggered, this, [this] {
        if (visible_.isEmpty())
            return;
        QGuiApplication::clipboard()->setText(visibleCsv());
        setStatusText(QString("copied %1 rows").arg(visible_.size()), "#98c379");
    });

    menu.exec(table_->viewport()->mapToGlobal(pos));
}
