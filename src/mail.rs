use lettre::{AsyncSmtpTransport, AsyncTransport, Message, Tokio1Executor, message::Mailbox};
use server_runtime::{Fault, setting};
use std::{io, time::Duration};

#[derive(Clone)]
pub(super) struct Mailer {
    smtp: AsyncSmtpTransport<Tokio1Executor>,
    from: Mailbox,
}

impl Mailer {
    pub(super) fn new(addr: &str, from: &str) -> io::Result<Self> {
        let invalid = || io::Error::other("Expected EW_SMTP_ADDR host:port");
        let (host, port) = addr.rsplit_once(':').ok_or_else(invalid)?;
        // This hop is for a trusted local relay such as Mailpit.
        let smtp = AsyncSmtpTransport::<Tokio1Executor>::builder_dangerous(host)
            .port(port.parse().map_err(|_| invalid())?)
            .timeout(Some(Duration::from_secs(5)))
            .build();
        Ok(Self {
            smtp,
            from: from
                .parse()
                .map_err(|_| io::Error::other("Invalid EW_MAIL_FROM"))?,
        })
    }
    pub(super) fn configured() -> io::Result<Self> {
        Self::new(&setting("EW_SMTP_ADDR")?, &setting("EW_MAIL_FROM")?)
    }
    pub(super) async fn send(&self, email: &str, code: String) -> Result<(), Fault> {
        let msg = Message::builder()
            .from(self.from.clone())
            .to(email.parse().map_err(|_| Fault::Invalid)?)
            .subject("Elsewire confirmation code")
            .body(format!(
                "Your Elsewire confirmation code is {code}. It expires in 10 minutes."
            ))
            .map_err(|_| Fault::Unavailable)?;
        self.smtp.send(msg).await.map_err(|_| Fault::Unavailable)?;
        Ok(())
    }
}
