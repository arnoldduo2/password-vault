/*
 * SPDX-License-Identifier: GPL-3.0-only
 */

#ifndef PROJECTVAULT_CLOUDBACKUP_H
#define PROJECTVAULT_CLOUDBACKUP_H

#include <QDir>
#include <QByteArray>
#include <QString>
#include <QVector>

class QWidget;

namespace ProjectVault
{
enum class BackupProvider
{
    GoogleDrive,
    OneDrive,
    MyStorage
};

struct CloudBackupFile
{
    QString id;
    QString name;
    QString date;
};

class CloudBackup
{
public:
    CloudBackup(BackupProvider provider, const QDir& configuration, QWidget* parent);
    bool connectAccount(const QString& identifier, const QString& secret, QString& error);
    bool upload(const QString& localPath, QString& error, const QByteArray& expectedHash = {});
    QVector<CloudBackupFile> list(QString& error);
    bool download(const CloudBackupFile& file, const QString& destination, QString& error);

private:
    QString accessToken(QString& error);

    BackupProvider m_provider;
    QDir m_configuration;
    QWidget* m_parent;
};
} // namespace ProjectVault

#endif
