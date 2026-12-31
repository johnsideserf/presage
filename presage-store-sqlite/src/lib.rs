use std::{
    collections::HashMap,
    path::{Path, PathBuf},
    str::FromStr,
    sync::{Mutex, PoisonError},
    time::Duration,
};

use presage::{
    libsignal_service::{
        libsignal_account_keys::AccountEntropyPool, prelude::MasterKey, protocol::SenderCertificate,
    },
    model::settings::Settings,
    store::{SessionLock, StateStore, Store},
};
use protocol::{IdentityType, SqliteProtocolStore};
use sqlx::{
    SqlitePool, query, query_scalar,
    sqlite::{SqliteJournalMode, SqlitePoolOptions, SqliteSynchronous},
};

mod content;
mod data;
mod error;
mod protocol;
mod stories;

pub use error::SqliteStoreError;
pub use presage::model::identity::OnNewIdentity;
pub use sqlx::sqlite::SqliteConnectOptions;

use crate::error::SqlxErrorExt;

#[derive(Debug, Clone)]
pub struct SqliteStore {
    pub(crate) db: SqlitePool,
    pub(crate) trust_new_identities: OnNewIdentity,
    session_lock: SessionLock,
}

/// The lock of the database at `path`, one per file in this process. An in-memory database has a
/// unique name, so it doesn't share one.
fn session_lock_for(path: &Path) -> SessionLock {
    static LOCKS: Mutex<Option<HashMap<PathBuf, SessionLock>>> = Mutex::new(None);
    let path = path.canonicalize().unwrap_or_else(|_| path.to_path_buf());
    let mut locks = LOCKS.lock().unwrap_or_else(PoisonError::into_inner);
    let locks = locks.get_or_insert_default();
    locks.entry(path).or_default().clone()
}

impl SqliteStore {
    /// Begins a transaction that writes, taking the write lock at once. A deferred transaction
    /// that reads before it writes fails with `SQLITE_BUSY`, which no busy timeout waits out,
    /// when another connection to the database writes in between.
    pub(crate) async fn begin_write(
        &self,
    ) -> Result<sqlx::Transaction<'static, sqlx::Sqlite>, sqlx::Error> {
        self.db.begin_with("BEGIN IMMEDIATE").await
    }

    pub async fn open(
        url: &str,
        trust_new_identities: OnNewIdentity,
    ) -> Result<Self, SqliteStoreError> {
        Self::open_with_passphrase(url, None, trust_new_identities).await
    }

    pub async fn open_with_passphrase(
        url: &str,
        passphrase: Option<&str>,
        trust_new_identities: OnNewIdentity,
    ) -> Result<Self, SqliteStoreError> {
        // Escape the passphrase.
        let passphrase = passphrase.map(|p| p.replace("'", "''"));

        let options: SqliteConnectOptions = url.parse()?;
        let options = options.create_if_missing(true).foreign_keys(true);
        let options = if let Some(passphrase) = &passphrase {
            options.pragma("key", format!("'{passphrase}'"))
        } else {
            options
        };
        Self::open_with_options(options.clone(), trust_new_identities.clone()).await
    }

    pub async fn open_with_options(
        options: SqliteConnectOptions,
        trust_new_identities: OnNewIdentity,
    ) -> Result<Self, SqliteStoreError> {
        // A commit syncs to disk, which can take seconds on slow storage; sqlx waits 5 s by default.
        let options = options
            .journal_mode(SqliteJournalMode::Wal)
            .synchronous(SqliteSynchronous::Full)
            .busy_timeout(Duration::from_secs(30));
        let path = options.get_filename().to_path_buf();
        // Each connection carries its own page cache; sqlx's default of 10 is more than we need.
        let db = SqlitePoolOptions::new()
            .max_connections(3)
            .connect_with(options)
            .await?;

        sqlx::migrate!().run(&db).await?;
        Ok(Self {
            db,
            trust_new_identities,
            session_lock: session_lock_for(&path),
        })
    }
}

impl Store for SqliteStore {
    type Error = SqliteStoreError;

    type AciStore = SqliteProtocolStore;

    type PniStore = SqliteProtocolStore;

    async fn clear(&mut self) -> Result<(), SqliteStoreError> {
        query!("DELETE FROM kv").execute(&self.db).await?;
        Ok(())
    }

    fn aci_protocol_store(&self) -> Self::AciStore {
        SqliteProtocolStore {
            store: self.clone(),
            identity: IdentityType::Aci,
        }
    }

    fn pni_protocol_store(&self) -> Self::PniStore {
        SqliteProtocolStore {
            store: self.clone(),
            identity: IdentityType::Pni,
        }
    }

    fn session_lock(&self) -> SessionLock {
        self.session_lock.clone()
    }

    /// Closes the pool, waiting for all connections to close.
    /// Call before exit: SQLCipher's atexit cleanup races connections still closing.
    async fn close(&self) -> Result<(), SqliteStoreError> {
        self.db.close().await;
        Ok(())
    }
}

impl StateStore for SqliteStore {
    type StateStoreError = SqliteStoreError;

    async fn load_registration_data(
        &self,
    ) -> Result<Option<presage::manager::RegistrationData>, Self::StateStoreError> {
        query_scalar!("SELECT value FROM kv WHERE key = 'registration'")
            .fetch_optional(&self.db)
            .await?
            .map(|value| serde_json::from_slice(&value))
            .transpose()
            .map_err(From::from)
    }

    async fn save_registration_data(
        &mut self,
        state: &presage::manager::RegistrationData,
    ) -> Result<(), Self::StateStoreError> {
        let value = serde_json::to_string(state)?;
        query!(
            "INSERT OR REPLACE INTO kv (key, value) VALUES ('registration', ?)",
            value
        )
        .execute(&self.db)
        .await?;
        Ok(())
    }

    async fn load_settings(&self) -> Result<Option<Settings>, Self::StateStoreError> {
        query_scalar!("SELECT value FROM kv WHERE key = 'settings'")
            .fetch_optional(&self.db)
            .await?
            .map(|value| serde_json::from_slice(&value))
            .transpose()
            .map_err(From::from)
    }

    async fn save_settings(&mut self, settings: &Settings) -> Result<(), Self::StateStoreError> {
        let value = serde_json::to_string(settings)?;
        query!(
            "INSERT OR REPLACE INTO kv (key, value) VALUES ('settings', ?)",
            value
        )
        .execute(&self.db)
        .await?;
        Ok(())
    }

    async fn is_registered(&self) -> bool {
        self.load_registration_data().await.ok().flatten().is_some()
    }

    async fn clear_registration(&mut self) -> Result<(), Self::StateStoreError> {
        let mut transaction = self.begin_write().await.into_protocol_error()?;
        query!("DELETE FROM kv").execute(&mut *transaction).await?;
        query!("DELETE FROM sessions")
            .execute(&mut *transaction)
            .await?;
        query!("DELETE FROM identities")
            .execute(&mut *transaction)
            .await?;
        query!("DELETE FROM pre_keys")
            .execute(&mut *transaction)
            .await?;
        query!("DELETE FROM signed_pre_keys")
            .execute(&mut *transaction)
            .await?;
        query!("DELETE FROM kyber_pre_keys")
            .execute(&mut *transaction)
            .await?;
        query!("DELETE FROM sender_keys")
            .execute(&mut *transaction)
            .await?;
        transaction.commit().await.into_protocol_error()?;
        Ok(())
    }

    async fn set_aci_identity_key_pair(
        &self,
        key_pair: presage::libsignal_service::protocol::IdentityKeyPair,
    ) -> Result<(), Self::StateStoreError> {
        let key = IdentityType::Aci.identity_key_pair_key();
        let value = key_pair.serialize();
        query!(
            "INSERT OR REPLACE INTO kv (key, value) VALUES (?, ?)",
            key,
            value
        )
        .execute(&self.db)
        .await?;
        Ok(())
    }

    async fn set_pni_identity_key_pair(
        &self,
        key_pair: presage::libsignal_service::protocol::IdentityKeyPair,
    ) -> Result<(), Self::StateStoreError> {
        let key = IdentityType::Pni.identity_key_pair_key();
        let value = key_pair.serialize();
        query!(
            "INSERT OR REPLACE INTO kv (key, value) VALUES (?, ?)",
            key,
            value
        )
        .execute(&self.db)
        .await?;
        Ok(())
    }

    async fn sender_certificate(&self) -> Result<Option<SenderCertificate>, Self::StateStoreError> {
        query_scalar!("SELECT value FROM kv WHERE key = 'sender_certificate' LIMIT 1")
            .fetch_optional(&self.db)
            .await?
            .map(|value| SenderCertificate::deserialize(&value))
            .transpose()
            .map_err(From::from)
    }

    async fn save_sender_certificate(
        &self,
        certificate: &SenderCertificate,
    ) -> Result<(), Self::StateStoreError> {
        let value = certificate.serialized()?;
        query!(
            "INSERT OR REPLACE INTO kv (key, value) VALUES ('sender_certificate', ?)",
            value
        )
        .execute(&self.db)
        .await?;
        Ok(())
    }

    async fn fetch_master_key(&self) -> Result<Option<MasterKey>, Self::StateStoreError> {
        query_scalar!("SELECT value FROM kv WHERE key = 'master_key' LIMIT 1")
            .fetch_optional(&self.db)
            .await?
            .map(|value| MasterKey::from_slice(&value))
            .transpose()
            .map_err(|_| SqliteStoreError::InvalidFormat)
    }

    async fn store_master_key(
        &self,
        master_key: Option<&MasterKey>,
    ) -> Result<(), Self::StateStoreError> {
        let value = master_key.map(|k| &k.inner[..]);
        if let Some(value) = value {
            query!(
                "INSERT OR REPLACE INTO kv (key, value) VALUES ('master_key', ?)",
                value
            )
            .execute(&self.db)
            .await?;
        } else {
            query!("DELETE FROM kv WHERE key = 'master_key'")
                .execute(&self.db)
                .await?;
        }
        Ok(())
    }

    async fn fetch_account_entropy_pool(
        &self,
    ) -> Result<Option<AccountEntropyPool>, Self::StateStoreError> {
        query_scalar!("SELECT value FROM kv WHERE key = 'account_entropy_pool' LIMIT 1")
            .fetch_optional(&self.db)
            .await?
            .map(|value| {
                AccountEntropyPool::from_str(
                    str::from_utf8(&value).map_err(|_| SqliteStoreError::InvalidFormat)?,
                )
                .map_err(|_| SqliteStoreError::InvalidFormat)
            })
            .transpose()
            .map_err(|_| SqliteStoreError::InvalidFormat)
    }

    async fn store_account_entropy_pool(
        &self,
        aep: Option<&AccountEntropyPool>,
    ) -> Result<(), Self::StateStoreError> {
        let value = aep.map(|k| k.to_string().into_bytes());
        if let Some(value) = value {
            query!(
                "INSERT OR REPLACE INTO kv (key, value) VALUES ('account_entropy_pool', ?)",
                value
            )
            .execute(&self.db)
            .await?;
        } else {
            query!("DELETE FROM kv WHERE key = 'account_entropy_pool'")
                .execute(&self.db)
                .await?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn close_closes_the_pool() -> Result<(), Box<dyn std::error::Error>> {
        let store = SqliteStore::open(":memory:", OnNewIdentity::Trust)
            .await
            .unwrap();
        let clone = store.clone();

        store.close().await?;

        assert!(clone.db.is_closed());
        Ok(())
    }

    const AEP: &str = "dtjs858asj6tv0jzsqrsmj0ubp335pisj98e9ssnss8myoc08drhtcktyawvx45l";

    #[tokio::test]
    async fn master_key_is_derived_from_the_account_entropy_pool_and_stored()
    -> Result<(), Box<dyn std::error::Error>> {
        let store = SqliteStore::open(":memory:", OnNewIdentity::Trust).await?;
        let aep = AccountEntropyPool::from_str(AEP)?;
        store.store_account_entropy_pool(Some(&aep)).await?;
        assert_eq!(store.fetch_master_key().await?, None);

        let expected = MasterKey {
            inner: aep.derive_svr_key(),
        };
        assert_eq!(store.fetch_or_derive_master_key().await?, Some(expected));
        assert_eq!(
            store.fetch_master_key().await?,
            Some(MasterKey {
                inner: aep.derive_svr_key(),
            })
        );
        Ok(())
    }

    #[tokio::test]
    async fn stored_master_key_wins_over_the_account_entropy_pool()
    -> Result<(), Box<dyn std::error::Error>> {
        let store = SqliteStore::open(":memory:", OnNewIdentity::Trust).await?;
        let aep = AccountEntropyPool::from_str(AEP)?;
        store.store_account_entropy_pool(Some(&aep)).await?;
        let stored = MasterKey { inner: [7; 32] };
        store.store_master_key(Some(&stored)).await?;

        assert_eq!(store.fetch_or_derive_master_key().await?, Some(stored));
        Ok(())
    }

    #[tokio::test]
    async fn no_master_key_without_an_account_entropy_pool()
    -> Result<(), Box<dyn std::error::Error>> {
        let store = SqliteStore::open(":memory:", OnNewIdentity::Trust).await?;

        assert_eq!(store.fetch_or_derive_master_key().await?, None);
        assert_eq!(store.fetch_master_key().await?, None);
        Ok(())
    }
}
