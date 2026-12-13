use anyhow::Result;
use std::{cell::RefCell, collections::HashMap, rc::Rc};
use tokio::sync::OnceCell;

type SharedAnswer<T> = Rc<OnceCell<Result<T, String>>>;

pub(crate) struct Flights<T>(RefCell<HashMap<String, SharedAnswer<T>>>);

struct Lease<'a, T> {
    flights: &'a Flights<T>,
    name: &'a str,
    cell: SharedAnswer<T>,
}

impl<T> Drop for Lease<'_, T> {
    fn drop(&mut self) {
        let mut map = self.flights.0.borrow_mut();
        if (self.cell.initialized() || Rc::strong_count(&self.cell) == 2)
            && map
                .get(self.name)
                .is_some_and(|v| Rc::ptr_eq(v, &self.cell))
        {
            map.remove(self.name);
            if map.is_empty() && map.capacity() >= 128 {
                *map = HashMap::new();
            }
        }
    }
}

impl<T> Default for Flights<T> {
    fn default() -> Self {
        Self(RefCell::new(HashMap::new()))
    }
}

impl<T: Clone> Flights<T> {
    #[cfg(test)]
    pub(crate) fn is_empty(&self) -> bool {
        self.0.borrow().is_empty()
    }

    pub(crate) async fn lookup(
        &self,
        name: &str,
        query: impl Future<Output = Result<T>>,
    ) -> Result<T> {
        let cell = {
            let mut map = self.0.borrow_mut();
            match map.get(name) {
                Some(cell) => cell.clone(),
                None => {
                    let cell = Rc::new(OnceCell::new());
                    map.insert(name.to_owned(), cell.clone());
                    cell
                }
            }
        };
        let lease = Lease {
            flights: self,
            name,
            cell,
        };
        let value = lease
            .cell
            .get_or_init(|| async { query.await.map_err(|err| format!("{err:#}")) })
            .await;
        value.clone().map_err(anyhow::Error::msg)
    }
}

#[tokio::test]
async fn cancelled_burst_releases_the_index_after_the_last_waiter() {
    let flights = Flights::<()>::default();
    let names: Vec<_> = (0..256).map(|i| format!("{i}.test")).collect();
    let mut queries: Vec<_> = names
        .iter()
        .chain(names.first())
        .map(|name| Box::pin(flights.lookup(name, std::future::pending())))
        .collect();
    std::future::poll_fn(|cx| {
        for q in &mut queries {
            assert!(q.as_mut().poll(cx).is_pending());
        }
        std::task::Poll::Ready(())
    })
    .await;
    assert_eq!(flights.0.borrow().len(), 256);
    let last = queries.pop().unwrap();
    drop(queries);
    assert_eq!(flights.0.borrow().len(), 1);
    drop(last);
    assert_eq!(flights.0.borrow().capacity(), 0);
    flights.lookup(&names[0], async { Ok(()) }).await.unwrap();
    assert!(flights.is_empty());
}
