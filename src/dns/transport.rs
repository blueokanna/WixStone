use std::io;
use std::net::SocketAddr;
use std::pin::Pin;
use std::time::Duration;

use hickory_resolver::net::runtime::{
    RuntimeProvider, TokioRuntimeProvider, iocompat::AsyncIoTokioAsStd,
};
use socket2::{Domain, SockRef, Socket, Type};
use tokio::net::{TcpSocket, UdpSocket};

use crate::platform::Interface;

#[derive(Clone, Default)]
pub(super) struct Transport {
    runtime: TokioRuntimeProvider,
    interface: Option<Interface>,
}

impl Transport {
    pub fn new(interface: Option<&Interface>) -> Self {
        Self {
            interface: interface.cloned(),
            ..Self::default()
        }
    }
}

type Connect<T> = Pin<Box<dyn Future<Output = io::Result<T>> + Send>>;

impl RuntimeProvider for Transport {
    type Handle = <TokioRuntimeProvider as RuntimeProvider>::Handle;
    type Timer = <TokioRuntimeProvider as RuntimeProvider>::Timer;
    type Udp = <TokioRuntimeProvider as RuntimeProvider>::Udp;
    type Tcp = <TokioRuntimeProvider as RuntimeProvider>::Tcp;

    fn create_handle(&self) -> Self::Handle {
        self.runtime.create_handle()
    }

    fn bind_udp(&self, local: SocketAddr, server: SocketAddr) -> Connect<Self::Udp> {
        let Some(nic) = self
            .interface
            .clone()
            .filter(|_| !local.ip().is_unspecified())
        else {
            return self.runtime.bind_udp(local, server);
        };
        Box::pin(async move {
            let socket = Socket::new(Domain::for_address(server), Type::DGRAM, None)?;
            nic.bind_socket(&socket, server.is_ipv6())?;
            socket.set_nonblocking(true)?;
            socket.bind(&local.into())?;
            UdpSocket::from_std(socket.into())
        })
    }

    fn connect_tcp(
        &self,
        server: SocketAddr,
        local: Option<SocketAddr>,
        wait: Option<Duration>,
    ) -> Connect<Self::Tcp> {
        let (Some(nic), Some(local)) = (self.interface.clone(), local) else {
            return self.runtime.connect_tcp(server, local, wait);
        };
        Box::pin(async move {
            let socket = if server.is_ipv6() {
                TcpSocket::new_v6()?
            } else {
                TcpSocket::new_v4()?
            };
            nic.bind_socket(&SockRef::from(&socket), server.is_ipv6())?;
            socket.bind(local)?;
            socket.set_nodelay(true)?;
            let stream = tokio::time::timeout(
                wait.unwrap_or(Duration::from_secs(5)),
                socket.connect(server),
            )
            .await??;
            Ok(AsyncIoTokioAsStd(stream))
        })
    }
}
