/*
 * SPDX-License-Identifier: GPL-3.0-only
 */

#ifndef PROJECTVAULT_CATALOGSTORE_H
#define PROJECTVAULT_CATALOGSTORE_H

#include <QByteArray>
#include <QDir>
#include <QLockFile>
#include <QJsonObject>
#include <QSharedPointer>
#include <QString>
#include <QStringList>
#include <QUuid>
#include <QVector>

#include <optional>

class CompositeKey;

namespace ProjectVault
{
struct CatalogRecord
{
    QString name;
    QString service;
    QString environment;
    QString type;
    QString variable;
    QString protection;
    QString algorithm;
    QString rotated;
    QString due;
    QString notes;
    QString review;
    QString account;
    QString consoleUrl;
    QString username;
    QUuid id;
    bool hasPayload = false;
    bool payloadFile = false;
    // Standard tier: the value is one entry in the shared vault keyed by the catalog password.
    bool payloadShared = false;
    QUuid payloadId;
    QByteArray payloadDigest;
    // Schema 2. An account is a login to a site; a developer secret is tagged with its projects.
    bool isAccount = false;
    QStringList projects;
    QStringList apps;
    // Rotation interval in days: 0 = none, at most 3650. `due` is a legacy date kept for display only.
    int rotationDays = 0;
    // ISO date of the last save.
    QString updated;
    // ISO dates of value saves, newest first, at most 20.
    QStringList history;
    // For an OTP seed or recovery codes: the account record it belongs to.
    QUuid linkedId;
    // Schema 3. The name of the file the value was imported from; only used to suggest the export name.
    QString originalName;
    // Schema 4: what a payment item shows without a password, beside the bank or provider in `service`.
    // The end of the card or account number, always saved together with the value it comes from.
    QString lastFour;
    // The month a card expires, "yyyy-MM".
    QString expires;
    // The network of a crypto wallet.
    QString network;
};

// Identifies the current generation of the shared Standard-tier vault. Each write produces a new
// generation file; the catalog records which generation is live and its encrypted-file digest.
struct SharedVaultReference
{
    QUuid generation;
    QByteArray digest;
};

// The two kinds of record that can belong to a login (through linkedId). Neither needs a project or app tag.
enum class LinkKind
{
    Seed, // an OTP seed; a login has at most one
    Codes // recovery codes
};
std::optional<LinkKind> linkKind(const QString& type);
// The same for a record; an account is never linked to another one.
std::optional<LinkKind> linkKind(const CatalogRecord& record);

bool validConsoleUrl(const QString& value);
// The file name to suggest when exporting a record's value: the imported file's name, else the record name
// with an extension by type. Always a plain file name Windows accepts.
QString exportFileName(const CatalogRecord& record);
bool isProductionEnvironment(const QString& environment);

// The schema every save writes. 3 added OriginalName, 4 the payment fields, 5 the browser connection and the previous
// passwords in the value stores. A build that only knows an older schema would drop them on its next save, so it must
// refuse the file.
constexpr int CatalogSchema = 5;

class CatalogStore
{
public:
    explicit CatalogStore(QString path);
    const QString& path() const;
    bool exists() const;
    // Also true while the key is sealed.
    bool isOpen() const;
    // For a catalog that stays open behind a locked window: its key is kept encrypted in memory (CryptProtectMemory)
    // and only put together while something uses it. Closes the catalog when Windows can't encrypt it.
    void sealKey();
    void unsealKey();
    bool isSealed() const;
    bool usesKey(const CompositeKey& key) const;
    // `secret` is the second factor of a Hello-protected catalog (see HelloProtection.h); ignored for others.
    bool open(const QString& password, bool create, QString& error, const QByteArray& secret = {});
    // The wrapped second-factor secret, read from the unencrypted file header so it is known before unlocking.
    // Empty when the catalog opens with the password alone.
    QByteArray protectionBlob() const;
    bool isProtected() const;
    bool matchesSecret(const QByteArray& secret) const;
    // The key `password` stands for in this unlocked catalog: with the second factor when it is protected.
    QSharedPointer<CompositeKey> keyFor(const QString& password) const;
    // Turns the second factor on (secret and its blob) or off (both empty) and re-keys the shared vault and the
    // catalog: all or nothing. `password` must be the current one. A non-null `policy` replaces the sign-in policy
    // in that same catalog write.
    bool setProtection(const QString& password,
                       const QByteArray& secret,
                       const QByteArray& blob,
                       QString& error,
                       const QJsonObject* policy = nullptr);
    void close();
    // A non-null shared reference publishes a staged shared-vault generation together with the
    // catalog change. The previous generation is removed only after the catalog commit; on failure
    // the staged generation is discarded and the previous one stays live.
    bool saveRecord(CatalogRecord& record, QString& error, const SharedVaultReference* shared = nullptr);
    // Saves several records in one catalog commit: all of them or none.
    bool saveRecords(QVector<CatalogRecord>& records, QString& error, const SharedVaultReference* shared = nullptr);
    // Adds several new records in one catalog commit (an import): all of them or none. A null id gets a new one.
    bool addRecords(QVector<CatalogRecord>& records, QString& error, const SharedVaultReference* shared = nullptr);
    bool removeRecord(const QUuid& id, QString& error, const SharedVaultReference* shared = nullptr);
    // Removes several records in one catalog commit (a record and its linked records).
    bool removeRecords(const QVector<QUuid>& ids, QString& error, const SharedVaultReference* shared = nullptr);
    QByteArray encryptedSnapshot(QString& error) const;
    // Re-keys the shared vault (new generation) before the catalog, so a failure leaves the
    // previous catalog and shared vault usable with the previous password.
    bool changePassword(const QString& password, QString& error);
    const QJsonObject& authenticator() const;
    bool saveAuthenticator(const QJsonObject& state, QString& error);
    // Which factors each action asks for (see SignInPolicy.h); empty until the user saves a choice.
    const QJsonObject& signInPolicy() const;
    bool saveSignInPolicy(const QJsonObject& policy, QString& error);
    // The browser connection: PIN hash, paired browsers and excluded sites (see BrowserAccess.h).
    const QJsonObject& browserAccess() const;
    bool saveBrowserAccess(const QJsonObject& access, QString& error);
    // The schema the open catalog was read with; it becomes the newest one at the next save. 0 while closed.
    int loadedSchema() const;
    const QVector<CatalogRecord>& records() const;
    const SharedVaultReference& sharedVault() const;
    QDir payloadDirectory() const;

private:
    friend class KeyAccess;
    // The key itself, sealed or not; null while closed.
    QSharedPointer<const CompositeKey> key() const;
    bool write(const QVector<CatalogRecord>& records, QString& error, bool creating = false);
    bool rekey(const QString& password, const QByteArray& secret, const QByteArray& blob, QString& error);
    bool commit(const QVector<CatalogRecord>& records, const SharedVaultReference* shared, QString& error);

    QString m_path;
    QLockFile m_lock;
    // Null while closed, and while m_sealedKey holds its parts instead.
    QSharedPointer<const CompositeKey> m_key;
    QByteArray m_sealedKey;
    // Set together with the second part of m_key while the catalog is Hello-protected.
    QByteArray m_protectionBlob;
    QByteArray m_fileHash;
    QVector<CatalogRecord> m_records;
    QJsonObject m_authenticator;
    QJsonObject m_signInPolicy;
    QJsonObject m_browserAccess;
    int m_loadedSchema = 0;
    SharedVaultReference m_shared;
};

// The key of an open catalog for as long as this lives. Without a password typed, so only for the browser broker.
class KeyAccess
{
public:
    explicit KeyAccess(const CatalogStore& store);
    // Null when the catalog is closed.
    QSharedPointer<const CompositeKey> key() const;

private:
    QSharedPointer<const CompositeKey> m_key;
};
} // namespace ProjectVault

#endif
