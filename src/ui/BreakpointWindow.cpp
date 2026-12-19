#include "BreakpointWindow.h"
#include "Icons.h"

#include <QComboBox>
#include <QDateTime>
#include <QFontDatabase>
#include <QHBoxLayout>
#include <QHeaderView>
#include <QLabel>
#include <QMessageBox>
#include <QPlainTextEdit>
#include <QPushButton>
#include <QRegularExpression>
#include <QShortcut>
#include <QSplitter>
#include <QStringDecoder>
#include <QTimer>
#include <QTreeWidget>
#include <QVBoxLayout>

namespace {

enum { ColTime, ColStage, ColApp, ColWhat };

QString hexText(const QByteArray &b)
{
    QString out;
    for (qsizetype i = 0; i < b.size(); ++i) {
        out += QStringLiteral("%1").arg(quint8(b[i]), 2, 16, QChar(u'0'));
        out += (i % 16 == 15) ? u'\n' : u' ';
    }
    return out.trimmed();
}

bool fromHex(const QString &text, QByteArray *out)
{
    QString digits = text;
    digits.remove(QRegularExpression(QStringLiteral("\\s+")));
    if (digits.size() % 2 || digits.contains(QRegularExpression(QStringLiteral("[^0-9a-fA-F]"))))
        return false;
    *out = QByteArray::fromHex(digits.toLatin1());
    return true;
}

bool validUtf8(const QByteArray &b)
{
    QStringDecoder dec(QStringDecoder::Utf8, QStringDecoder::Flag::Stateless);
    const QString s = dec(b);
    Q_UNUSED(s)
    return !dec.hasError();
}

QString summary(const EditItem &it)
{
    switch (it.stage) {
    case EditStage::Request: return it.method + u' ' + it.url;
    case EditStage::Response: return QStringLiteral("%1 %2 %3").arg(it.status).arg(it.method, it.url);
    default: return it.url;
    }
}

} // namespace

BreakpointWindow::BreakpointWindow(TrafficEditor *editor, QWidget *parent)
    : QWidget(parent, Qt::Window), m_editor(editor)
{
    setWindowTitle(tr("Breakpoints"));
    setWindowIcon(icons::pause());
    auto *root = new QVBoxLayout(this);
    auto *split = new QSplitter(Qt::Horizontal, this);

    m_list = new QTreeWidget(split);
    m_list->setColumnCount(4);
    m_list->setHeaderLabels({tr("Time"), tr("Stage"), tr("Application"), tr("Message")});
    m_list->setRootIsDecorated(false);
    m_list->setAllColumnsShowFocus(true);
    m_list->header()->resizeSection(ColTime, 70);
    m_list->header()->resizeSection(ColStage, 110);
    m_list->header()->resizeSection(ColApp, 110);

    auto *right = new QWidget(split);
    auto *rl = new QVBoxLayout(right);
    rl->setContentsMargins(0, 0, 0, 0);
    auto *titleRow = new QHBoxLayout;
    m_title = new QLabel(right);
    m_title->setTextInteractionFlags(Qt::TextSelectableByMouse);
    m_title->setWordWrap(true);
    m_countdown = new QLabel(right);
    m_countdown->setEnabled(false);
    titleRow->addWidget(m_title, 1);
    titleRow->addWidget(m_countdown);
    rl->addLayout(titleRow);

    const QFont mono = QFontDatabase::systemFont(QFontDatabase::FixedFont);
    m_headLabel = new QLabel(tr("Start line and headers:"), right);
    rl->addWidget(m_headLabel);
    m_head = new QPlainTextEdit(right);
    m_head->setFont(mono);
    m_head->setLineWrapMode(QPlainTextEdit::NoWrap);
    rl->addWidget(m_head, 2);

    auto *bodyRow = new QHBoxLayout;
    bodyRow->addWidget(new QLabel(tr("Body:"), right));
    m_wsType = new QComboBox(right);
    m_wsType->addItem(tr("Text message"), true);
    m_wsType->addItem(tr("Binary message"), false);
    bodyRow->addWidget(m_wsType);
    bodyRow->addStretch(1);
    m_format = new QComboBox(right);
    m_format->addItem(tr("Text (UTF-8)"));
    m_format->addItem(tr("Hex"));
    bodyRow->addWidget(m_format);
    rl->addLayout(bodyRow);
    m_body = new QPlainTextEdit(right);
    m_body->setFont(mono);
    rl->addWidget(m_body, 3);

    auto *buttons = new QHBoxLayout;
    m_send = new QPushButton(tr("&Send Edited"), right);
    m_send->setToolTip(tr("Send the message as edited (Ctrl+Enter). Content-Length is set for the body."));
    m_pass = new QPushButton(tr("Send &Unchanged"), right);
    m_drop = new QPushButton(icons::block(), tr("&Drop"), right);
    m_drop->setToolTip(tr("Drop the message, as the rule's drop setting says"));
    m_passAll = new QPushButton(tr("Send &All Unchanged"), right);
    buttons->addWidget(m_send);
    buttons->addWidget(m_pass);
    buttons->addWidget(m_drop);
    buttons->addStretch(1);
    buttons->addWidget(m_passAll);
    rl->addLayout(buttons);

    split->addWidget(m_list);
    split->addWidget(right);
    split->setStretchFactor(0, 2);
    split->setStretchFactor(1, 3);
    root->addWidget(split);

    connect(m_list, &QTreeWidget::currentItemChanged, this, [this] {
        const int i = m_list->indexOfTopLevelItem(m_list->currentItem());
        if (i >= 0 && i < m_items.size() && m_items[i].id != m_shown)
            display(m_items[i]);
    });
    connect(m_format, &QComboBox::currentIndexChanged, this, [this](int i) { setBodyFormat(i == 1); });
    connect(m_send, &QPushButton::clicked, this, [this] { settle(EditResult::Replace); });
    connect(m_pass, &QPushButton::clicked, this, [this] { settle(EditResult::Pass); });
    connect(m_drop, &QPushButton::clicked, this, [this] { settle(EditResult::Drop); });
    connect(m_passAll, &QPushButton::clicked, this, [this] { m_editor->resolveAll(EditResult::Pass); });
    auto *sc = new QShortcut(QKeySequence(Qt::CTRL | Qt::Key_Return), this);
    connect(sc, &QShortcut::activated, this, [this] { settle(EditResult::Replace); });
    auto *sc2 = new QShortcut(QKeySequence(Qt::CTRL | Qt::Key_Enter), this);
    connect(sc2, &QShortcut::activated, this, [this] { settle(EditResult::Replace); });

    connect(m_editor, &TrafficEditor::pendingChanged, this, &BreakpointWindow::refresh);
    auto *timer = new QTimer(this);
    timer->setInterval(1000);
    connect(timer, &QTimer::timeout, this, &BreakpointWindow::tick);
    timer->start();
    resize(1000, 620);
    refresh();
}

void BreakpointWindow::refresh()
{
    m_items = m_editor->pending();
    m_list->blockSignals(true);
    m_list->clear();
    int keep = -1;
    for (int i = 0; i < m_items.size(); ++i) {
        const EditItem &it = m_items[i];
        auto *row = new QTreeWidgetItem(m_list, {QDateTime::fromMSecsSinceEpoch(it.timeMs).toString(QStringLiteral("HH:mm:ss")),
                                                 editStageText(it.stage), it.app, summary(it)});
        row->setToolTip(ColWhat, summary(it) + u'\n' + tr("Rule: %1").arg(it.ruleName));
        if (it.id == m_shown)
            keep = i;
    }
    m_list->blockSignals(false);
    if (keep >= 0) {
        m_list->setCurrentItem(m_list->topLevelItem(keep));
    } else if (!m_items.isEmpty()) {
        m_list->setCurrentItem(m_list->topLevelItem(0));
        display(m_items.first());
    } else {
        m_shown = 0;
        m_title->setText(tr("No message is held. Messages a breakpoint rule matches appear here."));
        m_head->clear();
        m_body->clear();
    }
    const bool any = m_shown != 0;
    for (QWidget *w : {static_cast<QWidget *>(m_head), static_cast<QWidget *>(m_body), static_cast<QWidget *>(m_format),
                       static_cast<QWidget *>(m_send), static_cast<QWidget *>(m_pass), static_cast<QWidget *>(m_drop)})
        w->setEnabled(any);
    m_passAll->setEnabled(!m_items.isEmpty());
    setWindowTitle(m_items.isEmpty() ? tr("Breakpoints") : tr("Breakpoints (%1)").arg(m_items.size()));
    tick();
}

void BreakpointWindow::display(const EditItem &item)
{
    m_shown = item.id;
    m_current = item;
    m_title->setText(QStringLiteral("<b>%1</b> &nbsp; %2<br>%3")
                         .arg(editStageText(item.stage).toHtmlEscaped(), item.app.toHtmlEscaped(),
                              (summary(item) + QStringLiteral("  —  ") + tr("Rule: %1").arg(item.ruleName)).toHtmlEscaped()));
    const bool http = item.isHttp();
    m_headLabel->setVisible(http);
    m_head->setVisible(http);
    m_wsType->setVisible(!http);
    if (http)
        m_head->setPlainText(item.headText());
    else
        m_wsType->setCurrentIndex(item.wsText ? 0 : 1);
    // Text when it reads as text, else hex.
    const bool hex = !validUtf8(item.body);
    m_hex = hex;
    m_format->blockSignals(true);
    m_format->setCurrentIndex(hex ? 1 : 0);
    m_format->blockSignals(false);
    m_body->setPlainText(hex ? hexText(item.body) : QString::fromUtf8(item.body));
    m_body->setReadOnly(http && item.noBody);
}

void BreakpointWindow::setBodyFormat(bool hex)
{
    if (hex == m_hex)
        return;
    QByteArray bytes;
    if (m_hex) {
        if (!fromHex(m_body->toPlainText(), &bytes)) {
            QMessageBox::warning(this, windowTitle(), tr("The body is not valid hex."));
            m_format->blockSignals(true);
            m_format->setCurrentIndex(1);
            m_format->blockSignals(false);
            return;
        }
    } else {
        bytes = m_body->toPlainText().toUtf8();
    }
    if (!hex && !validUtf8(bytes)
        && QMessageBox::question(this, windowTitle(), tr("The body is not valid UTF-8 text; showing it as text may change it. Show it anyway?"))
               != QMessageBox::Yes) {
        m_format->blockSignals(true);
        m_format->setCurrentIndex(1);
        m_format->blockSignals(false);
        return;
    }
    m_hex = hex;
    m_body->setPlainText(hex ? hexText(bytes) : QString::fromUtf8(bytes));
}

bool BreakpointWindow::edited(EditItem *out, QString *error) const
{
    *out = m_current;
    if (m_current.isHttp() && !out->setHeadText(m_head->toPlainText(), error))
        return false;
    if (!m_current.isHttp())
        out->wsText = m_wsType->currentData().toBool();
    if (m_hex) {
        if (!fromHex(m_body->toPlainText(), &out->body)) {
            *error = tr("The body is not valid hex.");
            return false;
        }
    } else {
        out->body = m_body->toPlainText().toUtf8();
    }
    return true;
}

void BreakpointWindow::settle(EditResult::Kind kind)
{
    if (!m_shown)
        return;
    EditResult r;
    r.kind = kind;
    if (kind == EditResult::Replace) {
        QString error;
        if (!edited(&r.item, &error)) {
            QMessageBox::warning(this, windowTitle(), error);
            return;
        }
    }
    const quint64 id = m_shown;
    m_shown = 0;
    m_editor->resolve(id, r);
}

void BreakpointWindow::tick()
{
    if (!m_shown) {
        m_countdown->clear();
        return;
    }
    const qint64 left = (m_current.timeMs + qint64(TrafficEditor::kBreakpointTimeoutSec) * 1000
                         - QDateTime::currentMSecsSinceEpoch()) / 1000;
    m_countdown->setText(tr("Passes unchanged in %1 s").arg(qMax<qint64>(0, left)));
}
