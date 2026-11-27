#![allow(clippy::unwrap_used, clippy::missing_panics_doc, clippy::indexing_slicing)]

pub mod conformance;
pub mod fixtures;
mod mem;

pub use mem::MemStore;

pub fn block_on<F: Future>(future: F) -> F::Output {
    let mut future = core::pin::pin!(future);
    let mut cx = core::task::Context::from_waker(core::task::Waker::noop());
    loop {
        if let core::task::Poll::Ready(out) = future.as_mut().poll(&mut cx) {
            return out;
        }
        std::thread::yield_now();
    }
}

pub async fn join<A: Future, B: Future>(a: A, b: B) -> (A::Output, B::Output) {
    let (mut a, mut b) = (core::pin::pin!(a), core::pin::pin!(b));
    let (mut out_a, mut out_b) = (None, None);
    core::future::poll_fn(|cx| {
        if out_a.is_none()
            && let core::task::Poll::Ready(v) = a.as_mut().poll(cx)
        {
            out_a = Some(v);
        }
        if out_b.is_none()
            && let core::task::Poll::Ready(v) = b.as_mut().poll(cx)
        {
            out_b = Some(v);
        }
        if out_a.is_some() && out_b.is_some() { core::task::Poll::Ready(()) } else { core::task::Poll::Pending }
    })
    .await;
    (out_a.unwrap(), out_b.unwrap())
}

#[cfg(test)]
mod tests {
    crate::conformance!(super::MemStore::default(), crate::block_on);
}
