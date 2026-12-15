//! The agent browser's saved logins in the store (schema 6): the write paths of
//! [`crate::browser`]. Every write starts with `ready`, works on a copy of the current state,
//! drops approvals that no longer fit their site, checks the rules across records and commits
//! once with its audit note; a refusal writes nothing. The audit detail is ids and fixed words
//! only, never a value (the caller makes it).

use super::{Store, StoreError};
use crate::browser::{
    self, BrowserApprovalRecord, BrowserApprovals, BrowserSiteRecord, BrowserSites,
};
use crate::db::{AuditNote, State};

impl Store {
    fn browser_supported(&self) -> Result<(), StoreError> {
        if (self.schema.len() as u32) < crate::db::BROWSER_SINCE {
            return Err(StoreError::Refused("browser records need schema 6"));
        }
        Ok(())
    }

    fn commit_browser(&mut self, mut next: State, note: AuditNote) -> Result<(), StoreError> {
        next.browser.settle(&next.devices);
        browser::check(&next.browser, false).map_err(StoreError::Refused)?;
        self.commit_note(next, note)
    }

    /// Add a site (`expected_revision` `None`: there must be none with its id), or replace the
    /// one with the same id whose revision is still `expected_revision` (an edit: the caller
    /// bumped the record's revision). Checked and written in one step. Approvals that its new
    /// origins or agents no longer cover go in the same commit.
    pub fn put_browser_site(
        &mut self,
        record: BrowserSiteRecord,
        expected_revision: Option<u64>,
        note: AuditNote,
    ) -> Result<(), StoreError> {
        self.ready()?;
        self.browser_supported()?;
        if !record.well_formed() {
            return Err(StoreError::Refused("a browser site record is malformed"));
        }
        let now = self
            .current
            .state
            .browser
            .sites
            .get(&record.id)
            .map(|s| s.revision);
        if now != expected_revision {
            return Err(StoreError::Refused("the browser site changed"));
        }
        // Defence in depth (the daemon refuses first): no new or widened site while locked,
        // decided under the same store lock as the lock itself.
        if self.current.state.emergency_locked {
            return Err(StoreError::Refused("emergency locked"));
        }
        let mut next = self.current.state.clone();
        next.browser.sites.insert(record.row_id(), record);
        self.commit_browser(next, note)
    }

    /// Remove a site and its approvals. `Ok(false)`, nothing written, if there is none.
    pub fn remove_browser_site(&mut self, id: &str, note: AuditNote) -> Result<bool, StoreError> {
        self.ready()?;
        self.browser_supported()?;
        let mut next = self.current.state.clone();
        if next.browser.sites.remove(id).is_none() {
            return Ok(false);
        }
        self.commit_browser(next, note)?;
        Ok(true)
    }

    /// Remember a phone approval (it must fit its site now).
    pub fn put_browser_approval(
        &mut self,
        record: BrowserApprovalRecord,
        note: AuditNote,
    ) -> Result<(), StoreError> {
        self.ready()?;
        self.browser_supported()?;
        if !record.well_formed() {
            return Err(StoreError::Refused(
                "a browser approval record is malformed",
            ));
        }
        // Decided under the same store lock as the emergency lock: an approval signed before the
        // lock but written after it is refused (the lock cleared the others).
        if self.current.state.emergency_locked {
            return Err(StoreError::Refused("emergency locked"));
        }
        let mut next = self.current.state.clone();
        let id = record.row_id();
        next.browser.approvals.insert(id.clone(), record);
        next.browser.settle(&next.devices);
        if !next.browser.approvals.contains_key(&id) {
            return Err(StoreError::Refused("the approval does not fit its site"));
        }
        self.commit_browser(next, note)
    }

    /// Revoke a remembered approval. `Ok(false)`, nothing written, if there is none.
    pub fn remove_browser_approval(
        &mut self,
        id: &str,
        note: AuditNote,
    ) -> Result<bool, StoreError> {
        self.ready()?;
        self.browser_supported()?;
        let mut next = self.current.state.clone();
        if next.browser.approvals.remove(id).is_none() {
            return Ok(false);
        }
        self.commit_browser(next, note)?;
        Ok(true)
    }

    pub fn browser_sites(&self) -> BrowserSites {
        self.current.state.browser.sites.clone()
    }

    pub fn browser_approvals(&self) -> BrowserApprovals {
        self.current.state.browser.approvals.clone()
    }
}
