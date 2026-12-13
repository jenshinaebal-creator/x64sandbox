#pragma once

#include "gui/records.h"
#include "ida/analysis.h"

#include <QHash>
#include <QJsonObject>
#include <QSet>
#include <QVector>
#include <QWidget>

#include <memory>

class QLabel;
class QLineEdit;
class QPlainTextEdit;
class QPushButton;
class QSyntaxHighlighter;
class QTabWidget;
class QTreeWidget;
class QTreeWidgetItem;
class GhidraClient;

class DisasmTab : public QWidget {
    Q_OBJECT
public:
    explicit DisasmTab(QWidget* parent = nullptr);
    ~DisasmTab() override;

    void addRecords(const QVector<TraceRecord>& records);
    void clearAll();
    void clearAnalysis();
    void setSample(const QString& path, quint64 imageBase, quint64 entryPoint, bool is64);
    void setRip(quint64 rip);
    void setBreakpoints(const QSet<quint64>& breakpoints);
    void setIs64(bool is64);
    QString filterText() const;
    void setFilterText(const QString& text);
    void goToRip();
    void gotoAddress(quint64 address);
    void decompileAddress(quint64 address);
    void applyTheme(bool light);
    QVector<TraceRecord> allRecords() const { return records_; }
    bool hasAnalysis() const { return analysis_ != nullptr; }

    // Synchronous query surface used by the MCP server. These run on the GUI
    // thread and read the same analysis and Ghidra session the tabs display.
    QJsonObject mcpFunctions(const QJsonObject& args) const;
    QJsonObject mcpDisassembly(const QJsonObject& args) const;
    QJsonObject mcpXrefs(const QJsonObject& args) const;
    QJsonObject mcpImports(const QJsonObject& args) const;
    QJsonObject mcpDecompile(const QJsonObject& args);

signals:
    void breakpointToggled(quint64 address);

protected:
    bool eventFilter(QObject* watched, QEvent* event) override;

private:
    void buildUi();
    void rebuildTrace();
    void scheduleTraceRebuild();
    void rebuildListing();
    void rebuildFunctionList();
    void applyFilter();
    void updateStatus();
    void updateNavButtons();
    void navigateTo(quint64 address, bool recordHistory = true);
    void selectFunction(quint64 start);
    void requestDecompile(quint64 start);
    void showDecompilerMessage(const QString& title, const QString& text);
    void showDecompilerCode(quint64 start, const QString& code);
    void onGhidraStatus(const QString& status, const QString& detail);
    void onSymbolsReady(const QHash<quint64, QString>& names,
                        const QHash<quint64, QString>& signatures);
    void onDecompiled(quint64 addr, const QString& name, const QString& signature,
                      const QString& code);
    quint64 addressAtTraceBlock(int blockNumber) const;
    QString formatTraceRecord(const TraceRecord& record) const;
    QString formatInstruction(const ida::Instruction& insn) const;
    QString functionBanner(const ida::Function& fn) const;
    quint64 functionAtLine(int blockNumber) const;
    QString decompileBlocking(quint64 start, int timeoutMs, QString* error);

    QPlainTextEdit* view_ = nullptr; // execution trace
    QLineEdit* traceFilter_ = nullptr;
    QLabel* traceStatus_ = nullptr;
    QTabWidget* views_ = nullptr;
    QPlainTextEdit* listing_ = nullptr;
    QLabel* rip_ = nullptr;
    QLabel* status_ = nullptr;
    QLabel* sampleLabel_ = nullptr;
    QLabel* ghidraStatus_ = nullptr;
    QTreeWidget* functions_ = nullptr;
    QLineEdit* functionFilter_ = nullptr;
    QLineEdit* gotoEdit_ = nullptr;
    QPushButton* backButton_ = nullptr;
    QPushButton* forwardButton_ = nullptr;
    QPlainTextEdit* decompiler_ = nullptr;
    QLabel* decompilerTitle_ = nullptr;
    QLabel* decompilerStatus_ = nullptr;
    QPushButton* decompileRefresh_ = nullptr;
    QPushButton* decompileCopy_ = nullptr;
    QPushButton* followRipButton_ = nullptr;
    QSyntaxHighlighter* listingHighlight_ = nullptr;
    QSyntaxHighlighter* codeHighlight_ = nullptr;

    GhidraClient* ghidra_ = nullptr;
    std::shared_ptr<ida::Analysis> analysis_;
    QString samplePath_;
    QVector<quint64> lineAddrs_;
    QHash<quint64, int> lineOfAddr_;
    QVector<quint64> navHistory_;
    int navPos_ = -1;
    quint64 currentFunction_ = 0;
    quint64 pendingDecompile_ = 0;
    QHash<quint64, QString> decompileCache_;
    QSet<quint64> decompileRequested_;
    QVector<TraceRecord> records_;
    QSet<quint64> breakpoints_;
    quint64 currentRip_ = 0;
    quint64 pendingDecompileAddress_ = 0;
    int ripLine_ = -1;
    int addressDigits_ = 16;
    int mnemonicColumn_ = 0;
    bool rebuildQueued_ = false;
    bool updatingListing_ = false;
    quint64 analysisGeneration_ = 0;
};
