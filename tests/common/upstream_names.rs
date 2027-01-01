//! Upstream's names for what reads and makes protected values, on the values of the feature `sealed`.
//!
//! Downstream fork addition; see `FORK.md`. With this in scope, upstream's tests build with the
//! feature as they do without it. It is for tests alone: each call leaks an opened copy of the value
//! into ordinary memory, and panics if the system refuses to lock memory.
#![allow(dead_code, clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::ops::Deref;

use keepass::db::{Entry, EntryMut, EntryRef, EntryTrack, GroupMut, GroupRef, Revealed, Secret, Value};

fn leak<T: Secret + ToOwned + ?Sized>(value: Revealed<'_, T>) -> &'static T
where
    T::Owned: std::borrow::Borrow<T> + 'static,
{
    std::borrow::Borrow::borrow(&*Box::leak(Box::new(value.deref().to_owned())))
}

/// For `Value::get`, which gives a `&String` or a `&Vec<u8>`.
pub trait ValueNames<T: 'static> {
    fn protected(data: impl Into<T>) -> Self;
    fn get(&self) -> &T;
}

impl ValueNames<String> for Value<String> {
    fn protected(data: impl Into<String>) -> Self {
        Value::seal(data).unwrap()
    }
    fn get(&self) -> &String {
        Box::leak(Box::new(self.reveal().unwrap().to_owned()))
    }
}

impl ValueNames<Vec<u8>> for Value<Vec<u8>> {
    fn protected(data: impl Into<Vec<u8>>) -> Self {
        Value::seal(data).unwrap()
    }
    fn get(&self) -> &Vec<u8> {
        Box::leak(Box::new(self.reveal().unwrap().to_owned()))
    }
}

pub trait EntryNames {
    fn get(&self, key: &str) -> Option<&str>;
    fn set_protected(&mut self, key: impl Into<String>, value: impl Into<String>);

    fn get_raw_otp_value(&self) -> Option<&str> {
        self.get("otp")
    }
    fn get_title(&self) -> Option<&str> {
        self.get("Title")
    }
    fn get_username(&self) -> Option<&str> {
        self.get("UserName")
    }
    fn get_password(&self) -> Option<&str> {
        self.get("Password")
    }
    fn get_url(&self) -> Option<&str> {
        self.get("URL")
    }
}

impl EntryNames for Entry {
    fn get(&self, key: &str) -> Option<&str> {
        self.reveal(key).unwrap().map(leak)
    }
    fn set_protected(&mut self, key: impl Into<String>, value: impl Into<String>) {
        self.protect(key, value).unwrap()
    }
}

/// Its `protect` notes the time of the change, which that of `Entry` does not.
impl EntryNames for EntryTrack<'_> {
    fn get(&self, key: &str) -> Option<&str> {
        self.reveal(key).unwrap().map(leak)
    }
    fn set_protected(&mut self, key: impl Into<String>, value: impl Into<String>) {
        self.protect(key, value).unwrap()
    }
}

pub trait GroupRefNames {
    fn entry_by_name(&self, title: &str) -> Option<EntryRef<'_>>;
}

impl GroupRefNames for GroupRef<'_> {
    fn entry_by_name(&self, title: &str) -> Option<EntryRef<'_>> {
        self.find_entry(title).unwrap()
    }
}

pub trait GroupMutNames {
    fn entry_by_name_mut(&mut self, title: &str) -> Option<EntryMut<'_>>;
}

impl GroupMutNames for GroupMut<'_> {
    fn entry_by_name_mut(&mut self, title: &str) -> Option<EntryMut<'_>> {
        self.find_entry_mut(title).unwrap()
    }
}
