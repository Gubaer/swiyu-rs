use serde::Deserialize;

/// One page of a paginated registry list: `{"content": [...], "page": {...}}`.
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
    /// Whether this is the last page. An empty list reports zero pages.
    pub(crate) fn is_last(&self) -> bool {
        self.number + 1 >= self.total_pages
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
}
