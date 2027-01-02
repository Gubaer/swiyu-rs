use serde::Deserialize;

use super::RegistryError;

// Upper bound on the pages `fetch_all_pages` follows. The lists it reads are
// short (a business partner has at most 100 DIDs at 20 per page; a DID normally
// has one trust statement), so this only guards against a registry that keeps
// reporting more pages.
const MAX_PAGES: u32 = 50;

#[derive(Deserialize)]
pub(crate) struct ListPage<T> {
    pub(crate) content: Vec<T>,
    pub(crate) page: PageInfo,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct PageInfo {
    pub(crate) number: u32,
    pub(crate) total_pages: u32,
}

impl PageInfo {
    // An empty list reports zero pages, hence `>=`.
    pub(crate) fn is_last(&self) -> bool {
        self.number.saturating_add(1) >= self.total_pages
    }
}

// Fetches page after page with `fetch_page` until the registry reports the last
// one, and returns the items of all pages. `context` names the items, for the
// error message.
pub(crate) async fn fetch_all_pages<T>(
    context: &'static str,
    mut fetch_page: impl AsyncFnMut(u32) -> Result<ListPage<T>, RegistryError>,
) -> Result<Vec<T>, RegistryError> {
    let mut items = Vec::new();
    let mut page_number = 0;
    loop {
        let page = fetch_page(page_number).await?;
        items.extend(page.content);
        if page.page.is_last() {
            return Ok(items);
        }
        // Counted here, not taken from the response, so a registry that keeps
        // answering with the same page cannot loop forever.
        page_number += 1;
        if page_number >= MAX_PAGES {
            return Err(RegistryError::TooManyPages {
                context,
                total_pages: page.page.total_pages,
                max_pages: MAX_PAGES,
            });
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn page(number: u32, total_pages: u32) -> PageInfo {
        PageInfo {
            number,
            total_pages,
        }
    }

    #[test]
    fn last_page_is_detected() {
        assert!(!page(0, 2).is_last());
        assert!(page(1, 2).is_last());
        assert!(page(0, 1).is_last());
    }

    #[test]
    fn empty_list_has_no_further_page() {
        assert!(page(0, 0).is_last());
    }

    #[test]
    fn highest_page_number_does_not_overflow() {
        assert!(page(u32::MAX, 1).is_last());
    }

    #[tokio::test]
    async fn pages_are_collected_until_the_last_one() {
        let items = fetch_all_pages("numbers", async |page_number| {
            Ok(ListPage {
                content: vec![page_number],
                page: page(page_number, 3),
            })
        })
        .await
        .unwrap();
        assert_eq!(items, vec![0, 1, 2]);
    }

    #[tokio::test]
    async fn a_registry_reporting_too_many_pages_is_stopped() {
        let mut requests = 0;
        // Every response claims to be page 0 of 1000.
        let error = fetch_all_pages::<u32>("numbers", async |_| {
            requests += 1;
            Ok(ListPage {
                content: Vec::new(),
                page: page(0, 1000),
            })
        })
        .await
        .unwrap_err();
        assert!(matches!(
            error,
            RegistryError::TooManyPages {
                total_pages: 1000,
                ..
            }
        ));
        assert_eq!(requests, MAX_PAGES);
    }
}
