#include "gui/disasm_tab.h"

#include "ida/ghidra_client.h"
#include "ida/query.h"

#include <QClipboard>
#include <QColor>
#include <QElapsedTimer>
#include <QEventLoop>
#include <QFileInfo>
#include <QFont>
#include <QFutureWatcher>
#include <QGuiApplication>
#include <QHBoxLayout>
#include <QHeaderView>
#include <QJsonArray>
#include <QJsonValue>
#include <QLabel>
#include <QLineEdit>
#include <QMenu>
#include <QMouseEvent>
#include <QPlainTextEdit>
#include <QPushButton>
#include <QRegularExpression>
#include <QScrollBar>
#include <QSignalBlocker>
#include <QSplitter>
#include <QSyntaxHighlighter>
#include <QTabWidget>
#include <QTextBlock>
#include <QTextCharFormat>
#include <QTextCursor>
#include <QTextDocument>
#include <QTextEdit>
#include <QTextFormat>
#include <QTimer>
#include <QTreeWidget>
#include <QVBoxLayout>
#include <QVariant>

#include <QtConcurrent/QtConcurrentRun>

#include <algorithm>

namespace {

constexpr int kMaxRecords = 40000;
constexpr int kMaxVisible = 20000;
constexpr int kByteColumns = 24;
constexpr int kMnemonicWidth = 9;
constexpr int kBreakpointPrefix = 2;

bool gLightTheme = false;

QString hexAddress(quint64 value, int digits)
{
    return QString("0x") + QString::number(value, 16).rightJustified(digits, '0').toUpper();
}

QString hexCompact(quint64 value)
{
    return "0x" + QString::number(value, 16).toUpper();
}

quint64 parseUserAddress(const QString& text, bool* ok)
{
    QString value = text.trimmed();
    const bool hex = value.startsWith("0x", Qt::CaseInsensitive) ||
                     value.contains(QRegularExpression("[a-fA-F]"));
    if (value.startsWith("0x", Qt::CaseInsensitive)) value = value.mid(2);
    quint64 out = value.toULongLong(ok, hex ? 16 : 10);
    if (!*ok) out = value.toULongLong(ok, 16);
    return *ok ? out : 0;
}

QJsonObject jsonError(const QString& message)
{
    return QJsonObject{{"ok", false}, {"error", message}};
}

class ListingHighlighter : public QSyntaxHighlighter {
public:
    ListingHighlighter(QTextDocument* document, int addressWidth)
        : QSyntaxHighlighter(document), addressWidth_(addressWidth)
    {
    }

protected:
    void highlightBlock(const QString& text) override
    {
        if (text.isEmpty()) return;
        const bool light = gLightTheme;
        const QTextCharFormat comment = makeFormat(light ? "#2E7D32" : "#6A9955");
        const QTextCharFormat address = makeFormat(light ? "#6A737D" : "#6E7681");
        const QTextCharFormat bytes = makeFormat(light ? "#8A8F98" : "#8B949E");
        const QTextCharFormat mnemonic = makeFormat(light ? "#0B5CAD" : "#79C0FF");

        if (text.startsWith(';')) {
            setFormat(0, text.size(), comment);
            return;
        }

        const int addressStart = kBreakpointPrefix;
        setFormat(0, std::min(kBreakpointPrefix, (int)text.size()),
                  makeFormat(light ? "#C1121F" : "#E06C75"));
        const int addressLength = addressWidth_ + 2; // "0x" + digits
        setFormat(addressStart, std::min(addressLength, (int)text.size() - addressStart),
                  address);

        const int bytesStart = addressStart + addressLength + 2;
        if (bytesStart < text.size())
            setFormat(bytesStart, std::min(kByteColumns, (int)text.size() - bytesStart), bytes);

        const int mnemonicStart = bytesStart + kByteColumns + 2;
        if (mnemonicStart < text.size()) {
            int end = text.indexOf(' ', mnemonicStart);
            if (end < 0) end = text.size();
            setFormat(mnemonicStart, end - mnemonicStart, mnemonic);
        }

        const int commentStart = text.indexOf(';', mnemonicStart);
        if (commentStart >= 0)
            setFormat(commentStart, text.size() - commentStart, comment);
    }

private:
    static QTextCharFormat makeFormat(const char* color)
    {
        QTextCharFormat format;
        format.setForeground(QColor(color));
        return format;
    }

    int addressWidth_ = 16;
};

class CodeHighlighter : public QSyntaxHighlighter {
public:
    explicit CodeHighlighter(QTextDocument* document) : QSyntaxHighlighter(document) {}

protected:
    void highlightBlock(const QString& text) override
    {
        const bool light = gLightTheme;
        QTextCharFormat comment;
        comment.setForeground(QColor(light ? "#2E7D32" : "#6A9955"));
        QTextCharFormat keyword;
        keyword.setForeground(QColor(light ? "#0B5CAD" : "#569CD6"));
        keyword.setFontWeight(QFont::DemiBold);
        QTextCharFormat number;
        number.setForeground(QColor(light ? "#B45309" : "#B5CEA8"));
        QTextCharFormat string;
        string.setForeground(QColor(light ? "#A31515" : "#CE9178"));

        static const QStringList keywords = {
            "if", "else", "while", "for", "do", "switch", "case", "default",
            "return", "break", "continue", "goto", "void", "int", "uint",
            "char", "short", "long", "float", "double", "bool", "true", "false",
            "struct", "union", "enum", "typedef", "static", "const", "extern",
            "unsigned", "signed", "sizeof", "undefined", "undefined4",
            "undefined8", "code", "byte", "ushort", "ulong", "uintptr_t",
        };

        int commentStart = text.indexOf("//");
        if (commentStart >= 0) {
            setFormat(commentStart, text.size() - commentStart, comment);
        }
        const int blockComment = text.indexOf("/*");
        if (blockComment >= 0) setFormat(blockComment, text.size() - blockComment, comment);

        for (int i = 0; i < text.size();) {
            const QChar ch = text.at(i);
            if (ch == '"' || ch == '\'') {
                const QChar quote = ch;
                int end = i + 1;
                while (end < text.size()) {
                    if (text.at(end) == '\\') {
                        end += 2;
                        continue;
                    }
                    if (text.at(end) == quote) {
                        end++;
                        break;
                    }
                    end++;
                }
                setFormat(i, end - i, string);
                i = end;
                continue;
            }
            if (ch.isDigit()) {
                int end = i + 1;
                while (end < text.size() && (text.at(end).isLetterOrNumber() ||
                                             text.at(end) == 'x' || text.at(end) == 'X'))
                    end++;
                setFormat(i, end - i, number);
                i = end;
                continue;
            }
            if (ch.isLetter() || ch == '_') {
                int end = i + 1;
                while (end < text.size() && (text.at(end).isLetterOrNumber() ||
                                             text.at(end) == '_'))
                    end++;
                const QString word = text.mid(i, end - i);
                if (keywords.contains(word)) setFormat(i, end - i, keyword);
                i = end;
                continue;
            }
            i++;
        }
    }
};

} // namespace

DisasmTab::DisasmTab(QWidget* parent) : QWidget(parent)
{
    buildUi();
}

DisasmTab::~DisasmTab() = default;

void DisasmTab::buildUi()
{
    auto* root = new QVBoxLayout(this);
    root->setContentsMargins(6, 6, 6, 6);
    root->setSpacing(6);

    auto* bar = new QHBoxLayout;
    sampleLabel_ = new QLabel("no sample", this);
    sampleLabel_->setObjectName("sectionLabel");
    bar->addWidget(sampleLabel_);

    backButton_ = new QPushButton("Back", this);
    backButton_->setToolTip("Previous navigation target");
    backButton_->setEnabled(false);
    connect(backButton_, &QPushButton::clicked, this, [this] {
        if (navPos_ > 0 && navPos_ < navHistory_.size()) {
            navPos_--;
            const quint64 target = navHistory_[navPos_];
            navigateTo(target, false);
            updateNavButtons();
        }
    });
    bar->addWidget(backButton_);

    forwardButton_ = new QPushButton("Forward", this);
    forwardButton_->setToolTip("Next navigation target");
    forwardButton_->setEnabled(false);
    connect(forwardButton_, &QPushButton::clicked, this, [this] {
        if (navPos_ + 1 < navHistory_.size()) {
            navPos_++;
            const quint64 target = navHistory_[navPos_];
            navigateTo(target, false);
            updateNavButtons();
        }
    });
    bar->addWidget(forwardButton_);

    gotoEdit_ = new QLineEdit(this);
    gotoEdit_->setPlaceholderText("Go to address or function");
    gotoEdit_->setMaximumWidth(190);
    connect(gotoEdit_, &QLineEdit::returnPressed, this, [this] {
        const QString query = gotoEdit_->text().trimmed();
        if (query.isEmpty()) return;
        bool ok = false;
        const quint64 address = parseUserAddress(query, &ok);
        if (ok && address) {
            gotoAddress(address);
            return;
        }
        if (analysis_) {
            for (auto it = analysis_->functions.constBegin();
                 it != analysis_->functions.constEnd(); ++it) {
                if (it->name.compare(query, Qt::CaseInsensitive) == 0) {
                    selectFunction(it.key());
                    return;
                }
            }
        }
        status_->setText("No symbol matches " + query);
    });
    bar->addWidget(gotoEdit_);

    functionFilter_ = new QLineEdit(this);
    functionFilter_->setPlaceholderText("Filter functions...");
    functionFilter_->setClearButtonEnabled(true);
    connect(functionFilter_, &QLineEdit::textChanged, this,
            [this](const QString&) { applyFilter(); });
    bar->addWidget(functionFilter_, 1);

    followRipButton_ = new QPushButton("Follow RIP", this);
    connect(followRipButton_, &QPushButton::clicked, this, &DisasmTab::goToRip);
    bar->addWidget(followRipButton_);

    rip_ = new QLabel("rip: --", this);
    rip_->setObjectName("monoLabel");
    bar->addWidget(rip_);

    ghidraStatus_ = new QLabel("Ghidra: --", this);
    ghidraStatus_->setObjectName("chipLabel");
    ghidraStatus_->setToolTip("Ghidra decompiler state");
    bar->addWidget(ghidraStatus_);

    root->addLayout(bar);

    auto* splitter = new QSplitter(Qt::Horizontal, this);

    // Function browser ------------------------------------------------------
    auto* left = new QWidget(splitter);
    auto* leftLayout = new QVBoxLayout(left);
    leftLayout->setContentsMargins(0, 0, 4, 0);
    leftLayout->setSpacing(4);
    auto* functionsTitle = new QLabel("Functions", left);
    functionsTitle->setObjectName("sectionLabel");
    leftLayout->addWidget(functionsTitle);
    functions_ = new QTreeWidget(left);
    functions_->setColumnCount(3);
    functions_->setHeaderLabels({"Name", "Address", "Refs"});
    functions_->setRootIsDecorated(false);
    functions_->setUniformRowHeights(true);
    functions_->setAlternatingRowColors(true);
    functions_->setSelectionMode(QAbstractItemView::SingleSelection);
    functions_->header()->setStretchLastSection(false);
    functions_->header()->setSectionResizeMode(0, QHeaderView::Stretch);
    functions_->header()->setSectionResizeMode(1, QHeaderView::ResizeToContents);
    functions_->header()->setSectionResizeMode(2, QHeaderView::ResizeToContents);
    functions_->setContextMenuPolicy(Qt::CustomContextMenu);
    connect(functions_, &QTreeWidget::itemClicked, this,
            [this](QTreeWidgetItem* item, int) {
                if (!item) return;
                const quint64 start = item->data(0, Qt::UserRole).toULongLong();
                if (start) selectFunction(start);
            });
    connect(functions_, &QTreeWidget::customContextMenuRequested, this,
            [this](const QPoint& pos) {
                QTreeWidgetItem* item = functions_->itemAt(pos);
                if (!item) return;
                const quint64 start = item->data(0, Qt::UserRole).toULongLong();
                if (!start) return;
                QMenu menu(functions_);
                QAction* decompile = menu.addAction("Decompile with Ghidra");
                QAction* toggle = menu.addAction("Toggle breakpoint");
                menu.addSeparator();
                QAction* copyName = menu.addAction("Copy name");
                QAction* copyAddress = menu.addAction("Copy address");
                QAction* chosen = menu.exec(functions_->viewport()->mapToGlobal(pos));
                if (!chosen) return;
                if (chosen == decompile) {
                    selectFunction(start);
                } else if (chosen == toggle) {
                    emit breakpointToggled(start);
                } else if (chosen == copyName) {
                    QGuiApplication::clipboard()->setText(item->text(0));
                } else if (chosen == copyAddress) {
                    QGuiApplication::clipboard()->setText(hexCompact(start));
                }
            });
    leftLayout->addWidget(functions_, 1);
    splitter->addWidget(left);

    // Listing / trace -------------------------------------------------------
    views_ = new QTabWidget(splitter);
    views_->setDocumentMode(true);
    listing_ = new QPlainTextEdit(views_);
    listing_->setReadOnly(true);
    listing_->setUndoRedoEnabled(false);
    listing_->setLineWrapMode(QPlainTextEdit::NoWrap);
    listing_->setObjectName("monoView");
    listing_->setToolTip("Click a function body to decompile it. Double-click toggles a breakpoint. "
                         "Ctrl+click follows a call or jump target.");
    listing_->installEventFilter(this);
    listing_->setContextMenuPolicy(Qt::CustomContextMenu);
    connect(listing_, &QPlainTextEdit::cursorPositionChanged, this, [this] {
        if (updatingListing_ || !analysis_) return;
        const quint64 start = functionAtLine(listing_->textCursor().blockNumber());
        if (!start || start == currentFunction_) return;
        currentFunction_ = start;
        if (const ida::Function* fn = analysis_->functionAt(start))
            decompilerTitle_->setText(QString("%1  @  %2").arg(fn->name, hexCompact(start)));
        requestDecompile(start);
    });
    connect(listing_, &QPlainTextEdit::customContextMenuRequested, this,
            [this](const QPoint& pos) {
                const int block = listing_->cursorForPosition(pos).blockNumber();
                const quint64 addr = lineAddrs_.value(block, 0);
                const ida::Instruction* insn = nullptr;
                if (analysis_ && addr) {
                    const int idx = analysis_->indexOf(addr);
                    if (idx >= 0) insn = &analysis_->code[idx];
                }
                const ida::Function* fn = analysis_ && addr ? analysis_->functionContaining(addr)
                                                            : nullptr;
                QMenu menu(listing_);
                QAction* decompile = menu.addAction("Decompile function");
                QAction* follow = menu.addAction("Follow target");
                QAction* toggle = menu.addAction("Toggle breakpoint");
                menu.addSeparator();
                QAction* copyLine = menu.addAction("Copy line");
                QAction* copyAddress = menu.addAction("Copy address");
                decompile->setEnabled(fn != nullptr);
                follow->setEnabled(insn && insn->target && (insn->call || insn->jump));
                toggle->setEnabled(addr != 0);
                copyAddress->setEnabled(addr != 0);
                QAction* chosen = menu.exec(listing_->viewport()->mapToGlobal(pos));
                if (!chosen) return;
                if (chosen == decompile && fn) {
                    selectFunction(fn->start);
                } else if (chosen == follow && insn) {
                    navigateTo(insn->target, true);
                } else if (chosen == toggle) {
                    if (addr) emit breakpointToggled(addr);
                } else if (chosen == copyLine) {
                    QGuiApplication::clipboard()->setText(
                        listing_->cursorForPosition(pos).block().text());
                } else if (chosen == copyAddress) {
                    QGuiApplication::clipboard()->setText(hexCompact(addr));
                }
            });
    views_->addTab(listing_, "Listing");

    auto* tracePage = new QWidget(views_);
    auto* traceLayout = new QVBoxLayout(tracePage);
    traceLayout->setContentsMargins(0, 0, 0, 0);
    traceLayout->setSpacing(4);
    auto* traceBar = new QHBoxLayout;
    traceFilter_ = new QLineEdit(tracePage);
    traceFilter_->setPlaceholderText("Filter executed instructions...");
    traceFilter_->setClearButtonEnabled(true);
    connect(traceFilter_, &QLineEdit::textChanged, this,
            [this](const QString&) { scheduleTraceRebuild(); });
    traceBar->addWidget(traceFilter_, 1);
    auto* clearTrace = new QPushButton("Clear trace", tracePage);
    connect(clearTrace, &QPushButton::clicked, this, [this] {
        records_.clear();
        if (view_) view_->clear();
        if (traceStatus_) traceStatus_->setText("0 instructions");
    });
    traceBar->addWidget(clearTrace);
    traceStatus_ = new QLabel("0 instructions", tracePage);
    traceStatus_->setObjectName("hintLabel");
    traceBar->addWidget(traceStatus_);
    traceLayout->addLayout(traceBar);

    view_ = new QPlainTextEdit(tracePage);
    view_->setReadOnly(true);
    view_->setMaximumBlockCount(kMaxVisible);
    view_->setUndoRedoEnabled(false);
    view_->setLineWrapMode(QPlainTextEdit::NoWrap);
    view_->setObjectName("monoView");
    view_->setToolTip("Execution trace. Double-click a line to toggle a breakpoint.");
    view_->installEventFilter(this);
    view_->setContextMenuPolicy(Qt::CustomContextMenu);
    connect(view_, &QPlainTextEdit::customContextMenuRequested, this, [this](const QPoint& pos) {
        const int block = view_->cursorForPosition(pos).blockNumber();
        const quint64 addr = addressAtTraceBlock(block);
        QMenu menu(view_);
        QAction* toggle = menu.addAction("Toggle breakpoint");
        toggle->setEnabled(addr != 0);
        QAction* copyLine = menu.addAction("Copy line");
        QAction* copyAddr = menu.addAction("Copy address");
        copyAddr->setEnabled(addr != 0);
        QAction* chosen = menu.exec(view_->viewport()->mapToGlobal(pos));
        if (!chosen) return;
        if (chosen == toggle) {
            if (addr) emit breakpointToggled(addr);
        } else if (chosen == copyLine) {
            QGuiApplication::clipboard()->setText(view_->cursorForPosition(pos).block().text());
        } else if (chosen == copyAddr) {
            QGuiApplication::clipboard()->setText(hexAddress(addr, addressDigits_));
        }
    });
    traceLayout->addWidget(view_, 1);
    views_->addTab(tracePage, "Trace");

    splitter->addWidget(views_);

    // Decompiler ------------------------------------------------------------
    auto* right = new QWidget(splitter);
    auto* rightLayout = new QVBoxLayout(right);
    rightLayout->setContentsMargins(4, 0, 0, 0);
    rightLayout->setSpacing(4);
    decompilerTitle_ = new QLabel("Decompiler", right);
    decompilerTitle_->setObjectName("sectionLabel");
    decompilerTitle_->setTextInteractionFlags(Qt::TextSelectableByMouse);
    rightLayout->addWidget(decompilerTitle_);

    auto* decompileBar = new QHBoxLayout;
    decompilerStatus_ = new QLabel("idle", right);
    decompilerStatus_->setObjectName("hintLabel");
    decompileBar->addWidget(decompilerStatus_, 1);
    decompileRefresh_ = new QPushButton("Refresh", right);
    decompileRefresh_->setToolTip("Re-run Ghidra for the current function");
    connect(decompileRefresh_, &QPushButton::clicked, this, [this] {
        if (!currentFunction_) return;
        decompileCache_.remove(currentFunction_);
        requestDecompile(currentFunction_);
    });
    decompileBar->addWidget(decompileRefresh_);
    decompileCopy_ = new QPushButton("Copy", right);
    connect(decompileCopy_, &QPushButton::clicked, this, [this] {
        if (decompiler_) QGuiApplication::clipboard()->setText(decompiler_->toPlainText());
    });
    decompileBar->addWidget(decompileCopy_);
    rightLayout->addLayout(decompileBar);

    decompiler_ = new QPlainTextEdit(right);
    decompiler_->setReadOnly(true);
    decompiler_->setUndoRedoEnabled(false);
    decompiler_->setLineWrapMode(QPlainTextEdit::NoWrap);
    decompiler_->setObjectName("monoView");
    rightLayout->addWidget(decompiler_, 1);
    splitter->addWidget(right);

    splitter->setStretchFactor(0, 0);
    splitter->setStretchFactor(1, 3);
    splitter->setStretchFactor(2, 2);
    splitter->setSizes({340, 820, 500});
    root->addWidget(splitter, 1);

    status_ = new QLabel("No sample loaded", this);
    status_->setObjectName("hintLabel");
    root->addWidget(status_);

    listingHighlight_ = new ListingHighlighter(listing_->document(), addressDigits_);
    codeHighlight_ = new CodeHighlighter(decompiler_->document());

    ghidra_ = new GhidraClient(this);
    connect(ghidra_, &GhidraClient::statusChanged, this, &DisasmTab::onGhidraStatus);
    connect(ghidra_, &GhidraClient::symbolsReady, this, &DisasmTab::onSymbolsReady);
    connect(ghidra_, &GhidraClient::decompiled, this, &DisasmTab::onDecompiled);
    connect(ghidra_, &GhidraClient::decompileFailed, this,
            [this](quint64 addr, const QString& error) {
                decompileRequested_.remove(addr);
                if (addr != currentFunction_) return;
                decompilerStatus_->setText("Ghidra: failed");
                showDecompilerMessage("Decompiler",
                                      "Ghidra could not decompile this function.\n\n" + error);
            });
    onGhidraStatus(ghidra_->statusText(), ghidra_->detailText());

    showDecompilerMessage("Decompiler",
                          "; Select a function and Ghidra will decompile it here.\n"
                          "; The listing above annotates calls with Module!Function.");
}

bool DisasmTab::eventFilter(QObject* watched, QEvent* event)
{
    if (watched == listing_) {
        if (event->type() == QEvent::MouseButtonDblClick) {
            auto* mouse = static_cast<QMouseEvent*>(event);
            if (mouse->button() == Qt::LeftButton) {
                const int block =
                    listing_->cursorForPosition(mouse->position().toPoint()).blockNumber();
                const quint64 addr = lineAddrs_.value(block, 0);
                if (addr) {
                    emit breakpointToggled(addr);
                    return true;
                }
            }
        } else if (event->type() == QEvent::MouseButtonPress) {
            auto* mouse = static_cast<QMouseEvent*>(event);
            if (mouse->button() == Qt::LeftButton &&
                (mouse->modifiers() & Qt::ControlModifier) && analysis_) {
                const int block =
                    listing_->cursorForPosition(mouse->position().toPoint()).blockNumber();
                const quint64 addr = lineAddrs_.value(block, 0);
                const int idx = analysis_->indexOf(addr);
                if (idx >= 0) {
                    const ida::Instruction& insn = analysis_->code[idx];
                    if (insn.target && (insn.call || insn.jump)) {
                        navigateTo(insn.target, true);
                        return true;
                    }
                }
            }
        }
    } else if (watched == view_ && event->type() == QEvent::MouseButtonDblClick) {
        auto* mouse = static_cast<QMouseEvent*>(event);
        if (mouse->button() == Qt::LeftButton) {
            const int block = view_->cursorForPosition(mouse->position().toPoint()).blockNumber();
            const quint64 addr = addressAtTraceBlock(block);
            if (addr) {
                emit breakpointToggled(addr);
                return true;
            }
        }
    }
    return QWidget::eventFilter(watched, event);
}

QString DisasmTab::formatTraceRecord(const TraceRecord& record) const
{
    const QString marker = breakpoints_.contains(record.rip) ? QStringLiteral("\u25CF") : " ";
    return QString("%1 %2  %3").arg(marker, hexAddress(record.rip, addressDigits_), record.text);
}

void DisasmTab::addRecords(const QVector<TraceRecord>& records)
{
    if (records.isEmpty()) return;
    for (const TraceRecord& record : records) records_.push_back(record);
    if (records_.size() > kMaxRecords)
        records_.remove(0, records_.size() - kMaxRecords);

    if (!traceFilter_->text().isEmpty()) {
        scheduleTraceRebuild();
        return;
    }

    auto* sb = view_->verticalScrollBar();
    const bool atBottom = sb->value() >= sb->maximum() - 4;
    QString chunk;
    chunk.reserve(records.size() * 72);
    for (const TraceRecord& record : records) {
        chunk += formatTraceRecord(record);
        chunk += '\n';
    }
    view_->moveCursor(QTextCursor::End);
    view_->insertPlainText(chunk);
    if (atBottom) sb->setValue(sb->maximum());
    traceStatus_->setText(QString("%1 instructions").arg(records_.size()));
}

void DisasmTab::clearAll()
{
    records_.clear();
    if (view_) view_->clear();
    if (traceStatus_) traceStatus_->setText("0 instructions");
}

void DisasmTab::clearAnalysis()
{
    analysisGeneration_++;
    analysis_.reset();
    samplePath_.clear();
    if (listing_) {
        updatingListing_ = true;
        listing_->clear();
        updatingListing_ = false;
    }
    lineAddrs_.clear();
    lineOfAddr_.clear();
    decompileCache_.clear();
    decompileRequested_.clear();
    pendingDecompile_ = 0;
    currentFunction_ = 0;
    ripLine_ = -1;
    navHistory_.clear();
    navPos_ = -1;
    updateNavButtons();
    if (functions_) functions_->clear();
    showDecompilerMessage("Decompiler", "; Select a function to decompile.");
    if (ghidra_) ghidra_->closeSample();
    if (status_) status_->setText("No sample loaded");
    if (sampleLabel_) sampleLabel_->setText("no sample");
}

void DisasmTab::setSample(const QString& path, quint64 imageBase, quint64 entryPoint,
                          bool is64)
{
    clearAnalysis();
    if (path.isEmpty()) return;
    addressDigits_ = is64 ? 16 : 8;
    samplePath_ = path;
    pendingDecompileAddress_ = 0;
    if (listingHighlight_) {
        delete listingHighlight_;
        listingHighlight_ = new ListingHighlighter(listing_->document(), addressDigits_);
    }
    sampleLabel_->setText(QString("%1  ·  base %2  ·  entry %3")
                              .arg(QFileInfo(path).fileName(), hexCompact(imageBase),
                                   hexCompact(entryPoint)));
    sampleLabel_->setToolTip(path);
    rip_->setText("rip: " + hexAddress(currentRip_, addressDigits_));
    status_->setText("Disassembling " + QFileInfo(path).fileName() + "...");
    const QString absolute = QFileInfo(path).absoluteFilePath();

    const quint64 generation = ++analysisGeneration_;
    auto* watcher = new QFutureWatcher<std::shared_ptr<ida::Analysis>>(this);
    connect(watcher, &QFutureWatcherBase::finished, this, [this, watcher, generation] {
        std::shared_ptr<ida::Analysis> result = watcher->result();
        watcher->deleteLater();
        if (generation != analysisGeneration_) return;
        if (!result) {
            status_->setText("Disassembly failed");
            return;
        }
        analysis_ = result;
        rebuildListing();
        rebuildFunctionList();
        updateStatus();
        if (!result->valid && !result->warnings.isEmpty())
            status_->setText("Disassembly: " + result->warnings.first());
        if (pendingDecompileAddress_) {
            const quint64 target = pendingDecompileAddress_;
            pendingDecompileAddress_ = 0;
            decompileAddress(target);
        }
    });
    watcher->setFuture(QtConcurrent::run([absolute, imageBase] {
        return ida::analyzeFile(absolute, imageBase);
    }));

    ghidra_->openSample(absolute, imageBase);
    views_->setCurrentIndex(0);
}

void DisasmTab::setRip(quint64 rip)
{
    currentRip_ = rip;
    if (rip_) rip_->setText("rip: " + hexAddress(rip, addressDigits_));
    if (!analysis_ || !listing_) return;
    const int line = lineOfAddr_.value(rip, -1);
    if (line < 0) {
        if (ripLine_ >= 0) {
            listing_->setExtraSelections({});
            ripLine_ = -1;
        }
        return;
    }
    if (line == ripLine_) return;
    QTextCursor cursor(listing_->document()->findBlockByNumber(line));
    QTextEdit::ExtraSelection selection;
    selection.cursor = cursor;
    const bool dark = listing_->palette().color(QPalette::Base).lightness() < 128;
    selection.format.setBackground(dark ? QColor(38, 68, 46) : QColor(210, 238, 214));
    selection.format.setProperty(QTextFormat::FullWidthSelection, true);
    listing_->setExtraSelections({selection});
    ripLine_ = line;
}

void DisasmTab::setBreakpoints(const QSet<quint64>& breakpoints)
{
    breakpoints_ = breakpoints;
    if (analysis_) rebuildListing();
    else scheduleTraceRebuild();
}

void DisasmTab::setIs64(bool is64)
{
    const int digits = is64 ? 16 : 8;
    if (addressDigits_ == digits) return;
    addressDigits_ = digits;
    if (rip_) rip_->setText("rip: " + hexAddress(currentRip_, addressDigits_));
    if (listingHighlight_) {
        delete listingHighlight_;
        listingHighlight_ = new ListingHighlighter(listing_->document(), addressDigits_);
    }
    if (analysis_) {
        rebuildListing();
        rebuildFunctionList();
    } else {
        scheduleTraceRebuild();
    }
}

QString DisasmTab::filterText() const
{
    return functionFilter_ ? functionFilter_->text() : QString();
}

void DisasmTab::setFilterText(const QString& text)
{
    if (!functionFilter_) return;
    QSignalBlocker blockFunction(functionFilter_);
    QSignalBlocker blockTrace(traceFilter_);
    functionFilter_->setText(text);
    if (traceFilter_) traceFilter_->setText(text);
    if (analysis_) rebuildFunctionList();
    if (view_) rebuildTrace();
}

void DisasmTab::scheduleTraceRebuild()
{
    if (rebuildQueued_) return;
    rebuildQueued_ = true;
    QTimer::singleShot(150, this, [this] {
        rebuildQueued_ = false;
        rebuildTrace();
    });
}

void DisasmTab::rebuildTrace()
{
    if (!view_ || !traceFilter_) return;
    const QString needle = traceFilter_->text();
    auto* sb = view_->verticalScrollBar();
    const bool atBottom = sb->value() >= sb->maximum() - 4;
    view_->setUpdatesEnabled(false);
    view_->clear();

    QString chunk;
    chunk.reserve(std::min<int>(records_.size(), kMaxVisible) * 72);
    int shown = 0;
    for (const TraceRecord& record : records_) {
        if (shown >= kMaxVisible) break;
        const QString line = formatTraceRecord(record);
        if (!needle.isEmpty() && !line.contains(needle, Qt::CaseInsensitive)) continue;
        chunk += line;
        chunk += '\n';
        shown++;
    }
    view_->setPlainText(chunk);
    view_->setUpdatesEnabled(true);
    if (traceStatus_) {
        traceStatus_->setText(needle.isEmpty()
                                  ? QString("%1 instructions").arg(records_.size())
                                  : QString("%1 of %2 shown").arg(shown).arg(records_.size()));
    }
    if (atBottom) sb->setValue(sb->maximum());
}

QString DisasmTab::formatInstruction(const ida::Instruction& insn) const
{
    const QString marker = breakpoints_.contains(insn.addr) ? "* " : "  ";
    QString bytes;
    const int shownBytes = insn.size > 8 ? 7 : (int)insn.size;
    for (int i = 0; i < shownBytes; i++)
        bytes += QString("%1 ").arg(insn.bytes[i], 2, 16, QChar('0')).toUpper();
    if (insn.size > 8) bytes += "..";
    bytes = bytes.leftJustified(kByteColumns);

    QString line = marker + hexAddress(insn.addr, addressDigits_);
    line += "  ";
    line += bytes;
    line += "  ";
    line += insn.mnemonic.leftJustified(kMnemonicWidth);
    line += " ";
    line += insn.operands;
    if (!insn.comment.isEmpty()) {
        line += "  ";
        line += insn.comment;
    }
    return line;
}

QString DisasmTab::functionBanner(const ida::Function& fn) const
{
    QString detail = fn.name;
    if (fn.kind == ida::FunctionKind::ImportThunk)
        detail += QString("  ->  %1!%2").arg(fn.module, fn.importName);
    else if (fn.kind == ida::FunctionKind::Entry)
        detail += "  [entry point]";
    const QString range = QString("%1 - %2").arg(hexAddress(fn.start, addressDigits_),
                                                 hexAddress(fn.end, addressDigits_));
    return QString("%1  %2  (%3 insns)").arg(detail, range).arg(fn.instructions);
}

void DisasmTab::rebuildListing()
{
    if (!listing_) return;
    auto* sb = listing_->verticalScrollBar();
    const int scroll = sb->value();
    lineAddrs_.clear();
    lineOfAddr_.clear();
    if (!analysis_) {
        updatingListing_ = true;
        listing_->clear();
        updatingListing_ = false;
        return;
    }
    const ida::Analysis& a = *analysis_;
    const int digits = addressDigits_;
    QString out;
    out.reserve(std::min<qsizetype>(a.code.size(), 400000) * 96 + a.functions.size() * 160);

    auto append = [&](const QString& text, quint64 addr) {
        out += text;
        out += '\n';
        const int line = lineAddrs_.size();
        lineAddrs_.append(addr);
        if (addr && !lineOfAddr_.contains(addr)) lineOfAddr_.insert(addr, line);
    };

    append(QString("; x64 Sandbox static listing for %1").arg(a.sample), 0);
    append(QString("; image base %1   entry %2   %3")
               .arg(hexAddress(a.imageBase, digits),
                    hexAddress(a.entry, digits),
                    a.is64 ? "x86-64" : "x86"),
           0);
    QString sectionLine = "; sections:";
    for (const ida::SectionInfo& section : a.sections) {
        sectionLine += " " + section.name;
        if (section.executable) sectionLine += "(x)";
    }
    append(sectionLine, 0);
    append(QString("; %1 functions · %2 instructions · %3 imports")
               .arg(a.functions.size())
               .arg(a.code.size())
               .arg(a.imports.size()),
           0);
    append(QString(), 0);

    if (a.functions.isEmpty()) {
        append("; No function starts discovered; showing the linear sweep.", 0);
        for (const ida::Instruction& insn : a.code) append(formatInstruction(insn), insn.addr);
    } else {
        for (auto it = a.functions.constBegin(); it != a.functions.constEnd(); ++it) {
            const ida::Function& fn = it.value();
            const QString rule =
                "; " + QString(79, QChar('='));
            append(rule, 0);
            append("; " + functionBanner(fn), 0);
            if (!fn.signature.isEmpty()) {
                QString signature = fn.signature;
                signature.replace('\n', ' ');
                append("; " + signature, 0);
            }
            if (!fn.callers.isEmpty()) {
                QStringList callers;
                for (int i = 0; i < fn.callers.size() && i < 6; i++) {
                    const ida::Function* caller = a.functionAt(fn.callers[i]);
                    callers << (caller ? caller->name : hexCompact(fn.callers[i]));
                }
                if (fn.callers.size() > 6)
                    callers << QString("+%1 more").arg(fn.callers.size() - 6);
                append("; xrefs: " + callers.join(", "), 0);
            }
            append(rule, 0);

            const int idx = a.indexOf(fn.start);
            int printed = 0;
            if (idx >= 0) {
                for (int i = idx; i < a.code.size() && a.code[i].addr < fn.end; i++) {
                    append(formatInstruction(a.code[i]), a.code[i].addr);
                    printed++;
                }
            }
            if (!printed) append("; (no decoded instructions at this address)", 0);
            append(QString(), 0);
        }

        // Code before the first discovered function still belongs in the
        // listing; it is common for CRT stubs and data-in-text padding.
        bool orphanBanner = false;
        for (const ida::Instruction& insn : a.code) {
            if (a.functionContaining(insn.addr)) continue;
            if (!orphanBanner) {
                append("; " + QString(79, QChar('=')), 0);
                append("; code outside discovered functions", 0);
                append("; " + QString(79, QChar('=')), 0);
                orphanBanner = true;
            }
            append(formatInstruction(insn), insn.addr);
        }
        if (orphanBanner) append(QString(), 0);
    }
    append("; end of listing", 0);

    updatingListing_ = true;
    listing_->setPlainText(out);
    updatingListing_ = false;
    sb->setValue(std::min(scroll, sb->maximum()));
    ripLine_ = -1;
    setRip(currentRip_);
    updateStatus();
}

void DisasmTab::rebuildFunctionList()
{
    if (!functions_) return;
    QSignalBlocker blocker(functions_);
    functions_->clear();
    if (!analysis_) return;
    const QString filter = functionFilter_ ? functionFilter_->text() : QString();
    QTreeWidgetItem* selected = nullptr;
    for (auto it = analysis_->functions.constBegin(); it != analysis_->functions.constEnd();
         ++it) {
        const ida::Function& fn = it.value();
        auto* item = new QTreeWidgetItem(functions_);
        item->setText(0, fn.name);
        item->setText(1, hexCompact(fn.start));
        item->setText(2, QString::number(fn.callers.size()));
        item->setData(0, Qt::UserRole, QVariant::fromValue<qulonglong>(fn.start));
        QString tip = QString("%1\n%2 - %3\n%4 instructions")
                          .arg(fn.name, hexCompact(fn.start), hexCompact(fn.end))
                          .arg(fn.instructions);
        if (!fn.signature.isEmpty()) tip += "\n" + fn.signature;
        item->setToolTip(0, tip);
        item->setToolTip(1, tip);
        if (!filter.isEmpty()) {
            const bool matches = fn.name.contains(filter, Qt::CaseInsensitive) ||
                                 hexCompact(fn.start).contains(filter, Qt::CaseInsensitive);
            item->setHidden(!matches);
        }
        if (fn.start == currentFunction_) selected = item;
    }
    if (selected) {
        functions_->setCurrentItem(selected);
        functions_->scrollToItem(selected);
    }
}

void DisasmTab::applyFilter()
{
    if (analysis_) rebuildFunctionList();
    if (traceFilter_ && functionFilter_ &&
        traceFilter_->text() != functionFilter_->text()) {
        QSignalBlocker blocker(traceFilter_);
        traceFilter_->setText(functionFilter_->text());
        rebuildTrace();
    }
}

void DisasmTab::updateStatus()
{
    if (!status_) return;
    if (!analysis_) {
        status_->setText("No sample loaded");
        return;
    }
    status_->setText(QString("%1 instructions · %2 functions · %3 breakpoints")
                         .arg(analysis_->code.size())
                         .arg(analysis_->functions.size())
                         .arg(breakpoints_.size()));
}

void DisasmTab::updateNavButtons()
{
    if (backButton_) backButton_->setEnabled(navPos_ > 0);
    if (forwardButton_)
        forwardButton_->setEnabled(navPos_ >= 0 && navPos_ + 1 < navHistory_.size());
}

void DisasmTab::navigateTo(quint64 address, bool recordHistory)
{
    if (!analysis_ || !listing_) return;
    quint64 target = address;
    const ida::Function* fn = analysis_->functionContaining(address);
    if (analysis_->indexOf(address) < 0) {
        if (!fn) {
            status_->setText(hexCompact(address) + " is outside the image's code");
            return;
        }
        target = fn->start;
    }
    auto line = lineOfAddr_.constFind(target);
    if (line == lineOfAddr_.constEnd()) line = lineOfAddr_.constFind(address);
    if (line == lineOfAddr_.constEnd()) {
        status_->setText(hexCompact(address) + " has no listing line");
        return;
    }
    if (recordHistory) {
        if (navPos_ + 1 < navHistory_.size()) navHistory_.resize(navPos_ + 1);
        if (navHistory_.isEmpty() || navHistory_.last() != target) {
            navHistory_.append(target);
            navPos_ = navHistory_.size() - 1;
        }
        updateNavButtons();
    }
    views_->setCurrentIndex(0);
    updatingListing_ = true;
    QTextCursor cursor(listing_->document()->findBlockByNumber(line.value()));
    listing_->setTextCursor(cursor);
    listing_->centerCursor();
    updatingListing_ = false;
}

void DisasmTab::selectFunction(quint64 start)
{
    if (!start) return;
    navigateTo(start, true);
    currentFunction_ = start;
    if (analysis_) {
        if (const ida::Function* fn = analysis_->functionAt(start)) {
            decompilerTitle_->setText(
                QString("%1  @  %2").arg(fn->name, hexCompact(start)));
        }
    }
    requestDecompile(start);
}

void DisasmTab::requestDecompile(quint64 start)
{
    if (!start || !analysis_) return;
    currentFunction_ = start;
    const auto cached = decompileCache_.constFind(start);
    if (cached != decompileCache_.constEnd()) {
        showDecompilerCode(start, cached.value());
        return;
    }
    if (!ghidra_) return;
    if (ghidra_->ready()) {
        if (decompileRequested_.contains(start)) return;
        decompileRequested_.insert(start);
        decompilerStatus_->setText("Ghidra: decompiling...");
        ghidra_->requestDecompile(start);
        return;
    }
    pendingDecompile_ = start;
    const QString status = ghidra_->statusText();
    const QString detail = ghidra_->detailText();
    if (status.contains("unavailable") || status.contains("failed") ||
        status.contains("stopped")) {
        showDecompilerMessage("Decompiler",
                              "; " + status + "\n" +
                                  (detail.isEmpty() ? QString() : "; " + detail + "\n") +
                                  "; Ghidra is needed for decompilation. The listing and call "
                                  "annotations still work.");
        decompilerStatus_->setText(status);
    } else {
        showDecompilerMessage("Decompiler",
                              "; Ghidra is analyzing this sample.\n"
                              "; The function will decompile as soon as the session is ready.");
        decompilerStatus_->setText(status);
    }
}

void DisasmTab::showDecompilerMessage(const QString& title, const QString& text)
{
    if (decompilerTitle_) decompilerTitle_->setText(title);
    if (decompiler_) decompiler_->setPlainText(text);
}

void DisasmTab::showDecompilerCode(quint64 start, const QString& code)
{
    if (!analysis_) return;
    const ida::Function* fn = analysis_->functionAt(start);
    const QString name = fn ? fn->name : hexCompact(start);
    if (decompilerTitle_)
        decompilerTitle_->setText(QString("%1  @  %2").arg(name, hexCompact(start)));
    if (decompiler_) decompiler_->setPlainText(code);
    if (decompilerStatus_) decompilerStatus_->setText("Ghidra");
}

void DisasmTab::onGhidraStatus(const QString& status, const QString& detail)
{
    if (!ghidraStatus_) return;
    ghidraStatus_->setText(status);
    ghidraStatus_->setToolTip(detail);
    if (status.contains("ready")) {
        ghidraStatus_->setStyleSheet("color: #98c379;");
    } else if (status.contains("analyzing") || status.contains("idle")) {
        ghidraStatus_->setStyleSheet("color: #e5c07b;");
    } else {
        ghidraStatus_->setStyleSheet("color: #e06c75;");
    }
    if (ghidra_ && ghidra_->ready() && currentFunction_ &&
        !decompileCache_.contains(currentFunction_)) {
        requestDecompile(currentFunction_);
    }
    if (pendingDecompile_ && ghidra_ && ghidra_->ready()) {
        const quint64 pending = pendingDecompile_;
        pendingDecompile_ = 0;
        requestDecompile(pending);
    }
}

void DisasmTab::onSymbolsReady(const QHash<quint64, QString>& names,
                               const QHash<quint64, QString>& signatures)
{
    if (!analysis_) return;
    ida::applyGhidraSymbols(*analysis_, names, signatures);
    rebuildListing();
    rebuildFunctionList();
    updateStatus();
    if (currentFunction_) {
        if (const ida::Function* fn = analysis_->functionAt(currentFunction_))
            decompilerTitle_->setText(
                QString("%1  @  %2").arg(fn->name, hexCompact(currentFunction_)));
        // Symbol names do not change identities, but the rebuild resets the
        // viewport; put the selected function back under the cursor.
        navigateTo(currentFunction_, false);
    }
}

void DisasmTab::onDecompiled(quint64 addr, const QString& name, const QString& signature,
                             const QString& code)
{
    decompileRequested_.remove(addr);
    decompileCache_.insert(addr, code);
    if (analysis_) {
        auto it = analysis_->functions.find(addr);
        if (it != analysis_->functions.end() && it->signature.isEmpty() &&
            !signature.isEmpty())
            it->signature = signature;
    }
    if (addr != currentFunction_) return;
    Q_UNUSED(name);
    showDecompilerCode(addr, code);
}

quint64 DisasmTab::addressAtTraceBlock(int blockNumber) const
{
    if (!view_) return 0;
    const QTextBlock block = view_->document()->findBlockByNumber(blockNumber);
    if (!block.isValid()) return 0;
    const QString text = block.text();
    const int marker = text.indexOf("0x");
    if (marker < 0 || marker + 2 + addressDigits_ > text.size()) return 0;
    bool ok = false;
    const quint64 addr = text.mid(marker + 2, addressDigits_).toULongLong(&ok, 16);
    return ok ? addr : 0;
}

void DisasmTab::goToRip()
{
    if (!currentRip_) return;
    if (!analysis_) {
        status_->setText("No static disassembly loaded");
        return;
    }
    navigateTo(currentRip_, true);
}

void DisasmTab::gotoAddress(quint64 address)
{
    if (!address) return;
    navigateTo(address, true);
}

void DisasmTab::decompileAddress(quint64 address)
{
    if (!address) return;
    if (!analysis_) {
        pendingDecompileAddress_ = address;
        return;
    }
    const ida::Function* fn = analysis_->functionContaining(address);
    if (fn) {
        selectFunction(fn->start);
    } else {
        navigateTo(address, true);
        status_->setText(hexCompact(address) + " has no containing function");
    }
}

void DisasmTab::applyTheme(bool light)
{
    gLightTheme = light;
    if (listingHighlight_) listingHighlight_->rehighlight();
    if (codeHighlight_) codeHighlight_->rehighlight();
    ripLine_ = -1;
    setRip(currentRip_);
}

quint64 DisasmTab::functionAtLine(int blockNumber) const
{
    quint64 address = lineAddrs_.value(blockNumber, 0);
    if (!address || !analysis_) return 0;
    const ida::Function* fn = analysis_->functionContaining(address);
    return fn ? fn->start : 0;
}

QJsonObject DisasmTab::mcpFunctions(const QJsonObject& args) const
{
    if (!analysis_) return QJsonObject{{"ok", false},
                                      {"error", samplePath_.isEmpty()
                                                    ? "no sample loaded"
                                                    : "static analysis is still initializing; retry shortly"}};
    return ida::functionsQuery(*analysis_, args);
}

QJsonObject DisasmTab::mcpDisassembly(const QJsonObject& args) const
{
    if (!analysis_) return QJsonObject{{"ok", false},
                                      {"error", samplePath_.isEmpty()
                                                    ? "no sample loaded"
                                                    : "static analysis is still initializing; retry shortly"}};
    return ida::disassemblyQuery(*analysis_, args);
}

QJsonObject DisasmTab::mcpXrefs(const QJsonObject& args) const
{
    if (!analysis_) return QJsonObject{{"ok", false},
                                      {"error", samplePath_.isEmpty()
                                                    ? "no sample loaded"
                                                    : "static analysis is still initializing; retry shortly"}};
    return ida::xrefsQuery(*analysis_, args);
}

QJsonObject DisasmTab::mcpImports(const QJsonObject& args) const
{
    if (!analysis_) return QJsonObject{{"ok", false},
                                      {"error", samplePath_.isEmpty()
                                                    ? "no sample loaded"
                                                    : "static analysis is still initializing; retry shortly"}};
    return ida::importsQuery(*analysis_, args);
}

QString DisasmTab::decompileBlocking(quint64 start, int timeoutMs, QString* error)
{
    const auto cached = decompileCache_.constFind(start);
    if (cached != decompileCache_.constEnd()) return cached.value();
    if (!ghidra_) {
        *error = "Ghidra client is not initialized";
        return {};
    }
    if (!analysis_) {
        *error = "static analysis is still initializing";
        return {};
    }
    const QString code = ghidra_->decompileBlocking(start, timeoutMs, error);
    if (!code.isEmpty()) decompileCache_.insert(start, code);
    return code;
}

QJsonObject DisasmTab::mcpDecompile(const QJsonObject& args)
{
    if (!analysis_) return jsonError(samplePath_.isEmpty()
                                        ? "no sample loaded"
                                        : "static analysis is still initializing; retry shortly");
    const int timeout = std::clamp(args.value("timeout_ms").toInt(120000), 5000, 180000);
    QString error;
    quint64 query = ida::resolveAddressQuery(*analysis_, args, &error);
    if (!query && ghidra_) {
        const bool nameQuery = !args.contains("address") &&
                               (!args.value("function").toString().isEmpty() ||
                                !args.value("name").toString().isEmpty());
        // A Ghidra-only name (main, WinMain) is not in the analyzer's sub_ map
        // yet. Wait for the session, then resolve the name again.
        if (nameQuery && ghidra_->available() && !ghidra_->ready()) {
            QString waitError;
            if (ghidra_->waitUntilReady(timeout, &waitError))
                query = ida::resolveAddressQuery(*analysis_, args, &error);
            else
                error = waitError;
        }
    }
    if (!query) return jsonError(error);
    const ida::Function* fn = analysis_->functionContaining(query);
    if (!fn) return jsonError(hexCompact(query) + " is not inside a function");

    const quint64 start = fn->start;
    const bool refresh = args.value("refresh").toBool(false);
    if (refresh) {
        decompileCache_.remove(start);
        decompileRequested_.remove(start);
    }
    const bool cached = decompileCache_.contains(start);
    const QString code = decompileBlocking(start, timeout, &error);
    if (code.isEmpty()) return jsonError(error);

    QJsonObject out;
    out["ok"] = true;
    out["address"] = hexCompact(start);
    out["name"] = fn->name;
    out["signature"] = fn->signature;
    out["cached"] = cached;
    out["code"] = code;
    return out;
}
