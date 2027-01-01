//! What reads and sets the protected values of an entry. Each can fail, and has a name of its own:
//! upstream's `get`, `set_protected` and `entry_by_name` cannot say that they failed, so this build
//! does not have them.
//!
//! Downstream fork addition; see `FORK.md`.

use crate::db::{
    fields, Entry, EntryMut, EntryRef, EntryTrack, GroupMut, GroupRef, Revealed, Value, ValueError,
};

impl Entry {
    /// Get a field by name, and open it if it is protected
    ///
    /// Opening a protected value needs locked memory, so it can fail.
    pub fn reveal(&self, key: &str) -> Result<Option<Revealed<'_, str>>, ValueError> {
        self.fields.get(key).map(Value::reveal).transpose()
    }

    /// Set a field's protected value by name. After an error, the field is as it was.
    pub fn protect(&mut self, key: impl Into<String>, value: impl Into<String>) -> Result<(), ValueError> {
        self.set(key, Value::seal(value)?);
        Ok(())
    }

    /// Convenience method for getting the value of the 'otp' field
    pub fn reveal_raw_otp_value(&self) -> Result<Option<Revealed<'_, str>>, ValueError> {
        self.reveal(fields::OTP)
    }

    /// Convenience method for getting the value of the 'Title' field
    pub fn reveal_title(&self) -> Result<Option<Revealed<'_, str>>, ValueError> {
        self.reveal(fields::TITLE)
    }

    /// Convenience method for getting the value of the 'UserName' field
    pub fn reveal_username(&self) -> Result<Option<Revealed<'_, str>>, ValueError> {
        self.reveal(fields::USERNAME)
    }

    /// Convenience method for getting the value of the 'Password' field
    pub fn reveal_password(&self) -> Result<Option<Revealed<'_, str>>, ValueError> {
        self.reveal(fields::PASSWORD)
    }

    /// Convenience method for getting the value of the 'URL' field
    pub fn reveal_url(&self) -> Result<Option<Revealed<'_, str>>, ValueError> {
        self.reveal(fields::URL)
    }

    /// Convenience method for getting a TOTP from this entry
    #[cfg(feature = "totp")]
    pub fn get_otp(&self) -> Result<crate::db::TOTP, crate::db::TOTPError> {
        self.reveal_raw_otp_value()?
            .ok_or(crate::db::TOTPError::NoRecord)?
            .parse()
    }
}

impl EntryTrack<'_> {
    /// Set a protected field value, tracking changes. See [crate::db::fields] for common field names.
    ///
    /// After an error, neither the field nor the modification time has changed.
    pub fn protect(&mut self, key: impl Into<String>, value: impl Into<String>) -> Result<(), ValueError> {
        self.set(key, Value::seal(value)?);
        Ok(())
    }
}

impl GroupRef<'_> {
    /// Find a contained entry by title, case-insensitively.
    pub fn find_entry(&self, title: &str) -> Result<Option<EntryRef<'_>>, ValueError> {
        for e in self.entries() {
            if e.reveal_title()?.is_some_and(|t| t.eq_ignore_ascii_case(title)) {
                return Ok(Some(e));
            }
        }
        Ok(None)
    }
}

impl GroupMut<'_> {
    /// Find a contained entry by title, case-insensitively, and return a mutable reference to it.
    pub fn find_entry_mut(&mut self, title: &str) -> Result<Option<EntryMut<'_>>, ValueError> {
        let eid = self.as_ref().find_entry(title)?.map(|e| e.id());

        Ok(eid.and_then(move |id| self.database_mut().entry_mut(id)))
    }
}
