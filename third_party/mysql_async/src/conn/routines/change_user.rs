use futures_core::future::BoxFuture;
use futures_util::FutureExt;
use mysql_common::{
    constants::{UTF8MB4_GENERAL_CI, UTF8_GENERAL_CI},
    packets::{ComChangeUser, ComChangeUserMoreData},
    proto::MySerialize,
};
#[cfg(feature = "tracing")]
use tracing::debug_span;

use crate::Conn;

use super::Routine;

/// A routine that performs `COM_CHANGE_USER`.
#[derive(Debug, Copy, Clone)]
pub struct ChangeUser;

impl Routine<()> for ChangeUser {
    fn call<'a>(self, conn: &'a mut Conn) -> BoxFuture<'a, crate::Result<()>>
    where
        Self: 'a,
    {
        #[cfg(feature = "tracing")]
        let span = debug_span!(
            "mysql_async::change_user",
            mysql_async.connection.id = conn.id()
        );

        // AGETTALK patch (P2, P3): the password comes from `auth_pass` (set by
        // `Conn::change_user` for this call only); the scramble is wiped once serialized and the
        // packet goes through a secret buffer.
        let auth_data = conn
            .inner
            .auth_plugin
            .gen_data(conn.inner.auth_pass(), &conn.inner.nonce);
        let com_change_user = ComChangeUser::new()
            .with_user(conn.opts().user().map(|x| x.as_bytes()))
            .with_database(conn.opts().db_name().map(|x| x.as_bytes()))
            .with_auth_plugin_data(auth_data.as_deref())
            .with_more_data(Some(
                ComChangeUserMoreData::new(if conn.inner.version >= (5, 5, 3) {
                    UTF8MB4_GENERAL_CI
                } else {
                    UTF8_GENERAL_CI
                })
                .with_auth_plugin(Some(conn.inner.auth_plugin.clone()))
                .with_connect_attributes(conn.opts().connect_attributes().cloned()),
            ));
        let mut buf = crate::buffer_pool().get_secret(1024);
        com_change_user.serialize(buf.as_mut());
        drop(com_change_user);
        crate::conn::wipe_auth_data(auth_data);

        let fut = async move {
            conn.clean_dirty().await?;
            conn.reset_seq_id();
            conn.write_packet(buf).await?;
            conn.inner.auth_switched = false;
            conn.continue_auth().await?;
            Ok(())
        };

        #[cfg(feature = "tracing")]
        let fut = instrument_result!(fut, span);

        fut.boxed()
    }
}
