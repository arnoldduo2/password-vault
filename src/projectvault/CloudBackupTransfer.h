/*
 * SPDX-License-Identifier: GPL-3.0-only
 */

#ifndef PROJECTVAULT_CLOUDBACKUPTRANSFER_H
#define PROJECTVAULT_CLOUDBACKUPTRANSFER_H

#include "CloudBackup.h"

#include <QList>
#include <QPair>
#include <QUrl>

#include <functional>

namespace ProjectVault
{
using TransferHeaders = QList<QPair<QByteArray, QByteArray>>;

struct CloudResponse
{
    int status = 0;
    QByteArray body;
    QUrl redirect;
    bool complete = false;
    QByteArray location;
    QByteArray range;
    bool cancelled = false;
};

using SendCloudRequest = std::function<CloudResponse(const QUrl& url,
                                                     const QByteArray& method,
                                                     const QString& bearer,
                                                     const QByteArray& contentType,
                                                     const QByteArray& content,
                                                     const TransferHeaders& headers)>;

bool uploadInFragments(BackupProvider provider,
                       const QString& name,
                       const QByteArray& content,
                       const QString& bearer,
                       const SendCloudRequest& send);
} // namespace ProjectVault

#endif
