#pragma once

#include "gui/records.h"

#include <QString>
#include <QVector>
#include <QWidget>

#include <functional>

class QLabel;
class QLineEdit;
class QMenu;
class QPoint;
class QTableWidget;

// One resolved argument of a logged API call, as the context menu sees it.
struct ApiArgView {
    QString name;
    QString kind;
    quint64 value = 0;
    quint64 target = 0; // 0 when the argument is not a pointer
    quint64 size = 0;
    QString hint;       // short printable preview, when the target is text
};

class ApiCallsTab : public QWidget {
    Q_OBJECT
public:
    explicit ApiCallsTab(QWidget* parent = nullptr);
    void addRecords(const QVector<ApiRecord>& records);
    void clearAll();
    void setDumpResult(const QString& path, bool ok, const QString& error);
    void setFilterText(const QString& text);
    QVector<ApiRecord> allRecords() const { return records_; }

    // Supplied by the main window: asks the worker for the argument descriptors
    // of one call. Called synchronously while the context menu is built.
    void setArgProvider(std::function<QVector<ApiArgView>(quint64)> provider);

    // Builds the row menu without showing it, so it can be inspected or
    // screenshotted. Returns nullptr when the row is empty.
    QMenu* buildContextMenu(int row);

signals:
    // argIndex >= 0 dumps a single argument, -1 dumps all of them.
    void dumpRequested(quint64 seq, const QString& path, int argIndex,
                       bool includeBinary);

private:
    void rebuild();
    bool matches(const ApiRecord& r) const;
    void showContextMenu(const QPoint& pos);
    void requestDump(int row, int argIndex, bool includeBinary);
    QString rowCallText(int row) const;
    QString rowArgsText(int row) const;

    QLineEdit* filter_ = nullptr;
    QLabel* count_ = nullptr;
    QLabel* status_ = nullptr;
    QTableWidget* table_ = nullptr;
    QVector<ApiRecord> records_;
    std::function<QVector<ApiArgView>(quint64)> argProvider_;
    bool rebuildQueued_ = false;
};
