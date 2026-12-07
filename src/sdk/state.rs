//! Trusted SQLite state, not a cryptographic anti-rollback device.
//! Requires protected local disk, a single authoritative DB per receiving domain,
//! no stale restore. The database contains public policy metadata, not secret keys.
use super::SdkError;
use rusqlite::{params,Connection,OpenFlags,OptionalExtension,TransactionBehavior};
use std::{fs::OpenOptions, path::Path,time::Duration};

pub struct State{db:Connection}
fn db_error<T>(_:T)->SdkError{SdkError::State}
impl State{
    /// Explicit one-time initialization. Never silently recreates a missing DB.
    pub fn initialize(path:impl AsRef<Path>)->Result<Self,SdkError>{
        let path=path.as_ref();
        OpenOptions::new().write(true).create_new(true).open(path).map_err(db_error)?;
        let db=Self::connect(path)?;
        db.execute_batch("BEGIN IMMEDIATE;
          CREATE TABLE meta (id INTEGER PRIMARY KEY CHECK(id=1), deployment TEXT NOT NULL,
             revision INTEGER NOT NULL, digest BLOB NOT NULL);
          CREATE TABLE counters (identity TEXT NOT NULL, intent INTEGER NOT NULL,
             direction INTEGER NOT NULL, seq INTEGER NOT NULL CHECK(seq>=0),
             PRIMARY KEY(identity,intent,direction));
          PRAGMA user_version=1; COMMIT;").map_err(db_error)?;
        Ok(Self{db})
    }
    pub fn open(path:impl AsRef<Path>)->Result<Self,SdkError>{
        let db=Self::connect(path.as_ref())?;
        let v:i64=db.query_row("PRAGMA user_version",[],|r|r.get(0)).map_err(db_error)?;
        if v!=1{return Err(SdkError::State);}
        Ok(Self{db})
    }
    fn connect(path:&Path)->Result<Connection,SdkError>{
        let db=Connection::open_with_flags(path,OpenFlags::SQLITE_OPEN_READ_WRITE).map_err(db_error)?;
        db.busy_timeout(Duration::from_secs(5)).map_err(db_error)?;
        db.execute_batch("PRAGMA journal_mode=DELETE; PRAGMA synchronous=FULL; PRAGMA trusted_schema=OFF;").map_err(db_error)?;
        Ok(db)
    }
    pub(crate) fn activate(&mut self,deployment:&str,revision:u64,digest:&[u8;32])->Result<(),SdkError>{
        let revision=i64::try_from(revision).map_err(db_error)?;
        let tx=self.db.transaction_with_behavior(TransactionBehavior::Immediate).map_err(db_error)?;
        let existing:Option<(String,i64,Vec<u8>)>=tx.query_row(
            "SELECT deployment,revision,digest FROM meta WHERE id=1",[],
            |r|Ok((r.get(0)?,r.get(1)?,r.get(2)?))).optional().map_err(db_error)?;
        match existing{
            Some((dep,rev,hash))=>{
                if dep!=deployment||revision<rev||(revision==rev&&hash.as_slice()!=digest){return Err(SdkError::StalePolicy);}
                if revision>rev{
                    tx.execute("UPDATE meta SET revision=?1,digest=?2 WHERE id=1",params![revision,&digest[..]]).map_err(db_error)?;
                }
            }
            None=>{tx.execute("INSERT INTO meta VALUES(1,?1,?2,?3)",params![deployment,revision,&digest[..]]).map_err(db_error)?;}
        }
        tx.commit().map_err(db_error)
    }
    fn active(db:&Connection,digest:&[u8;32])->Result<(),SdkError>{
        let hash:Vec<u8>=db.query_row("SELECT digest FROM meta WHERE id=1",[],|r|r.get(0)).map_err(db_error)?;
        if hash.as_slice()!=digest{return Err(SdkError::StalePolicy);}
        Ok(())
    }
    pub(crate) fn check_active(&self,digest:&[u8;32])->Result<(),SdkError>{Self::active(&self.db,digest)}
    pub(crate) fn reserve(&mut self,digest:&[u8;32],identity:&str,intent:u8)->Result<u64,SdkError>{
        self.advance(digest,identity,intent,0,None)
    }
    pub(crate) fn consume(&mut self,digest:&[u8;32],identity:&str,intent:u8,seq:u64)->Result<(),SdkError>{
        self.advance(digest,identity,intent,1,Some(seq)).map(|_|())
    }
    fn advance(&mut self,digest:&[u8;32],identity:&str,intent:u8,direction:i64,requested:Option<u64>)->Result<u64,SdkError>{
        let tx=self.db.transaction_with_behavior(TransactionBehavior::Immediate).map_err(db_error)?;
        Self::active(&tx,digest)?;
        let last:i64=tx.query_row("SELECT seq FROM counters WHERE identity=?1 AND intent=?2 AND direction=?3",
            params![identity,intent,direction],|r|r.get(0)).optional().map_err(db_error)?.unwrap_or(0);
        let next=match requested{
            Some(n)=>{let n=i64::try_from(n).map_err(|_|SdkError::SequenceExhausted)?;
                if n<=last{return Err(SdkError::Replay);}n}
            None=>last.checked_add(1).ok_or(SdkError::SequenceExhausted)?,
        };
        tx.execute("INSERT INTO counters VALUES(?1,?2,?3,?4)
            ON CONFLICT(identity,intent,direction) DO UPDATE SET seq=excluded.seq",
            params![identity,intent,direction,next]).map_err(db_error)?;
        tx.commit().map_err(db_error)?;
        Ok(next as u64)
    }
}
