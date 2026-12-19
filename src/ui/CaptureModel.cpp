#include "CaptureModel.h"
#include "Icons.h"

#include "core/Utils.h"

#include <QCoreApplication>
#include <QDateTime>

// "rule:what it did" for each, or "Pass (no rule matched)" when no modify
// rule acted.
static QString editText(const CaptureSummary &r)
{
    if (r.edits.isEmpty())
        return QCoreApplication::translate("CaptureModel", "Pass (no rule matched)");
    // A rule's "Pass" shows only when it did nothing else on the connection
    // (a script that passed the request on and changed the response modified it).
    QStringList parts;
    for (const EditNote &n : r.edits) {
        if (n.outcome == EditOutcome::Passed) {
            bool other = false;
            for (const EditNote &m : r.edits)
                other = other || (m.rule == n.rule && m.outcome != EditOutcome::Passed);
            if (other)
                continue;
        }
        QString what;
        switch (n.outcome) {
        case EditOutcome::Passed: what = QCoreApplication::translate("CaptureModel", "Pass"); break;
        case EditOutcome::Modified: what = QCoreApplication::translate("CaptureModel", "Modified"); break;
        case EditOutcome::Dropped: what = QCoreApplication::translate("CaptureModel", "Dropped"); break;
        case EditOutcome::Answered: what = QCoreApplication::translate("CaptureModel", "Scripted"); break;
        }
        parts << n.rule + u':' + what;
    }
    return parts.join(QStringLiteral(", "));
}

CaptureModel::CaptureModel(Capture *capture, QObject *parent)
    : QAbstractTableModel(parent), m_capture(capture)
{
}

int CaptureModel::rowCount(const QModelIndex &parent) const
{
    return parent.isValid() ? 0 : m_rows.size();
}

int CaptureModel::columnCount(const QModelIndex &parent) const
{
    return parent.isValid() ? 0 : ColCount;
}

QVariant CaptureModel::data(const QModelIndex &index, int role) const
{
    if (!index.isValid() || index.row() >= m_rows.size())
        return {};
    const CaptureSummary &r = m_rows[index.row()];

    if (role == Qt::DisplayRole) {
        switch (index.column()) {
        case ColApp:
            return r.meta.appName;
        case ColTarget:
            return r.meta.target;
        case ColProto:
            return r.proto;
        case ColSent:
            return util::formatBytes(r.up);
        case ColReceived:
            return util::formatBytes(r.down);
        case ColTime:
            return r.meta.startMs ? QDateTime::fromMSecsSinceEpoch(r.meta.startMs).toString("HH:mm:ss") : QString();
        case ColModify:
            return editText(r);
        case ColStatus:
            if (r.truncated)
                return QCoreApplication::translate("CaptureModel", "Truncated");
            if (r.meta.udp)   // datagrams: no connection to be open or closed
                return r.synthesized ? QCoreApplication::translate("CaptureModel", "Answered locally") : QString();
            return r.open ? QCoreApplication::translate("CaptureModel", "Open")
                          : QCoreApplication::translate("CaptureModel", "Closed");
        }
    } else if (role == Qt::DecorationRole) {
        if (index.column() == ColProto && r.decrypted)
            return icons::lock();
    } else if (role == Qt::ToolTipRole) {
        if (index.column() == ColProto && r.decrypted)
            return QCoreApplication::translate("CaptureModel", "Decrypted from HTTPS");
        if (index.column() == ColModify && !r.edits.isEmpty())
            return QCoreApplication::translate("CaptureModel", "What modify rules did on this connection:\n%1")
                .arg(editText(r).replace(QStringLiteral(", "), QStringLiteral("\n")));
        if (index.column() == ColStatus && r.synthesized)
            return QCoreApplication::translate("CaptureModel",
                                               "WinRoute answered this query with a placeholder address; "
                                               "the proxy resolves the real name");
    } else if (role == Qt::TextAlignmentRole) {
        if (index.column() == ColSent || index.column() == ColReceived)
            return int(Qt::AlignRight | Qt::AlignVCenter);
    }
    return {};
}

QVariant CaptureModel::headerData(int section, Qt::Orientation o, int role) const
{
    if (o != Qt::Horizontal || role != Qt::DisplayRole)
        return {};
    switch (section) {
    case ColApp:
        return QCoreApplication::translate("CaptureModel", "Application");
    case ColTarget:
        return QCoreApplication::translate("CaptureModel", "Target");
    case ColProto:
        return QCoreApplication::translate("CaptureModel", "Protocol");
    case ColSent:
        return QCoreApplication::translate("CaptureModel", "Sent");
    case ColReceived:
        return QCoreApplication::translate("CaptureModel", "Received");
    case ColTime:
        return QCoreApplication::translate("CaptureModel", "Time");
    case ColModify:
        return QCoreApplication::translate("CaptureModel", "Action");
    case ColStatus:
        return QCoreApplication::translate("CaptureModel", "Status");
    }
    return {};
}

void CaptureModel::refresh()
{
    QList<CaptureSummary> fresh = m_capture->summaries();
    if (fresh.size() != m_rows.size()) {
        beginResetModel();
        m_rows = std::move(fresh);
        endResetModel();
    } else {
        m_rows = std::move(fresh);
        if (!m_rows.isEmpty())
            emit dataChanged(index(0, 0), index(m_rows.size() - 1, ColCount - 1));
    }
}

quint64 CaptureModel::idAt(int row) const
{
    return (row >= 0 && row < m_rows.size()) ? m_rows[row].meta.id : 0;
}

int CaptureModel::rowOfId(quint64 id) const
{
    for (int i = 0; i < m_rows.size(); ++i)
        if (m_rows[i].meta.id == id)
            return i;
    return -1;
}
