//! Route parameters (`/users/:id`, `/files/*`) and the templates that use their values.

use smallvec::SmallVec;

/// Names of the parameters of a route pattern, in the order the router returns their values.
/// The trailing `*` of a pattern is named `*`; a `*` inside a pattern cannot be referenced.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RouteParams {
    names: Box<[Box<str>]>,
}

impl RouteParams {
    pub fn from_pattern(pattern: &str) -> Self {
        let normalized = ophan_router::normalize_pattern(pattern);
        let mut names = Vec::new();
        let mut rest = normalized.as_str();

        while let Some(start) = rest.find('{') {
            if rest[start + 1..].starts_with('{') {
                rest = &rest[start + 2..];
                continue;
            }
            let Some(len) = rest[start + 1..].find('}') else {
                break;
            };
            let name = &rest[start + 1..start + 1 + len];
            names.push(match name {
                "*_" => "*".into(),
                _ => name.trim_start_matches('*').into(),
            });
            rest = &rest[start + 2 + len..];
        }

        Self { names: names.into_boxed_slice() }
    }

    pub fn is_empty(&self) -> bool {
        self.names.is_empty()
    }

    pub fn index(&self, name: &str) -> Option<usize> {
        if name == "_" {
            return None;
        }
        self.names.iter().position(|n| &**n == name)
    }

    pub fn names(&self) -> impl Iterator<Item = &str> {
        self.names.iter().map(|n| &**n).filter(|n| *n != "_")
    }
}

/// Values of the matched parameters, as byte ranges of the request path. Values are kept as
/// they appear in the URL, percent-encoded.
#[derive(Debug, Clone, Default)]
pub struct ParamSpans(SmallVec<[(u32, u32); 4]>);

impl ParamSpans {
    /// Records the values the router matched in `path`; each value is a slice of `path`.
    pub fn capture<'a>(path: &str, values: impl Iterator<Item = &'a str>) -> Self {
        let base = path.as_ptr() as usize;
        let spans = values
            .map(|value| {
                let start = (value.as_ptr() as usize).wrapping_sub(base);
                debug_assert!(start + value.len() <= path.len());
                (start as u32, value.len() as u32)
            })
            .collect();
        Self(spans)
    }

    /// Value of parameter `index` in `path`; empty when the route matched without it.
    pub fn value<'a>(&self, path: &'a str, index: usize) -> &'a str {
        self.0
            .get(index)
            .and_then(|&(start, len)| path.get(start as usize..(start + len) as usize))
            .unwrap_or("")
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum Part {
    Text(Box<str>),
    Param(usize),
}

/// Text with `{name}` references to route parameters, such as `/v2/accounts/{id}`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParamTemplate {
    parts: Box<[Part]>,
    text_len: usize,
}

impl ParamTemplate {
    /// Parses `template` against the parameters of a route. `{name}` must name one of them;
    /// braces around anything that is not a name are kept as text.
    pub fn parse(template: &str, params: &RouteParams) -> Result<Self, String> {
        let mut parts = Vec::new();
        let mut text = String::new();
        let mut rest = template;

        while let Some(start) = rest.find('{') {
            text.push_str(&rest[..start]);
            let after = &rest[start + 1..];

            let reference = after.find('}').map(|end| &after[..end]).filter(|name| is_param_name(name));
            let Some(name) = reference else {
                text.push('{');
                rest = after;
                continue;
            };

            let index = params.index(name).ok_or_else(|| format!("'{{{name}}}' is not a parameter of the route"))?;
            if !text.is_empty() {
                parts.push(Part::Text(std::mem::take(&mut text).into_boxed_str()));
            }
            parts.push(Part::Param(index));
            rest = &after[name.len() + 1..];
        }

        text.push_str(rest);
        if !text.is_empty() {
            parts.push(Part::Text(text.into_boxed_str()));
        }

        let text_len = parts
            .iter()
            .map(|part| match part {
                Part::Text(text) => text.len(),
                Part::Param(_) => 0,
            })
            .sum();

        Ok(Self { parts: parts.into_boxed_slice(), text_len })
    }

    /// Whether the template references a parameter; one without references is plain text.
    pub fn has_params(&self) -> bool {
        self.parts.iter().any(|part| matches!(part, Part::Param(_)))
    }

    /// The template with every parameter replaced by `value`.
    pub fn render_with(&self, value: &str) -> String {
        let mut out = String::with_capacity(self.text_len + value.len());
        for part in self.parts.iter() {
            match part {
                Part::Text(text) => out.push_str(text),
                Part::Param(_) => out.push_str(value),
            }
        }
        out
    }

    pub fn render(&self, path: &str, values: &ParamSpans) -> String {
        let mut out = String::with_capacity(self.text_len + path.len());
        for part in self.parts.iter() {
            match part {
                Part::Text(text) => out.push_str(text),
                Part::Param(index) => out.push_str(values.value(path, *index)),
            }
        }
        out
    }
}

fn is_param_name(name: &str) -> bool {
    name == "*"
        || name.bytes().next().is_some_and(|b| b.is_ascii_alphabetic() || b == b'_')
            && name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
}

#[cfg(test)]
mod tests {
    use super::*;
    use ophan_net::http::HttpMethodSet;
    use ophan_router::Router;

    fn matched(pattern: &str, path: &str) -> (RouteParams, ParamSpans) {
        let mut router = Router::new();
        router.add_route(pattern, HttpMethodSet::all(), vec![], ()).unwrap();
        let found = router.match_route(None, &http::Method::GET, path).unwrap();
        let spans = ParamSpans::capture(path, found.params.iter().map(|(_, v)| v));
        (RouteParams::from_pattern(pattern), spans)
    }

    #[test]
    fn names_follow_the_pattern() {
        assert_eq!(
            RouteParams::from_pattern("/users/:id/posts/:post").names().collect::<Vec<_>>(),
            ["id", "post"]
        );
        assert_eq!(
            RouteParams::from_pattern("/users/{id}/posts/{post}").names().collect::<Vec<_>>(),
            ["id", "post"]
        );
        assert_eq!(RouteParams::from_pattern("/files/*").names().collect::<Vec<_>>(), ["*"]);
        assert_eq!(RouteParams::from_pattern("/a/*/b/:id").names().collect::<Vec<_>>(), ["id"]);
        assert_eq!(RouteParams::from_pattern("/a/*/b/:id").index("id"), Some(1));
        assert!(RouteParams::from_pattern("/static").is_empty());
    }

    #[test]
    fn values_come_from_the_request_path() {
        let path = "/users/42/posts/7";
        let (params, spans) = matched("/users/:id/posts/:post", path);
        let template = ParamTemplate::parse("/v2/accounts/{id}/items/{post}", &params).unwrap();
        assert_eq!(template.render(path, &spans), "/v2/accounts/42/items/7");

        let path = "/files/a/b%20c.txt";
        let (params, spans) = matched("/files/*", path);
        let template = ParamTemplate::parse("/blobs/{*}", &params).unwrap();
        assert_eq!(template.render(path, &spans), "/blobs/a/b%20c.txt");
    }

    #[test]
    fn missing_values_are_empty() {
        let path = "/files";
        let (params, spans) = matched("/files/*", path);
        let template = ParamTemplate::parse("/blobs/{*}", &params).unwrap();
        assert_eq!(template.render(path, &spans), "/blobs/");
    }

    #[test]
    fn unknown_names_are_rejected_and_other_braces_kept() {
        let params = RouteParams::from_pattern("/users/:id");
        assert!(ParamTemplate::parse("/v2/{user}", &params).is_err());
        assert!(ParamTemplate::parse("/v2/{_}", &params).is_err());

        let template = ParamTemplate::parse(r#"{"id": "{id}"}"#, &params).unwrap();
        assert!(template.has_params());
        let path = "/users/9";
        let (_, spans) = matched("/users/:id", path);
        assert_eq!(template.render(path, &spans), r#"{"id": "9"}"#);

        assert!(!ParamTemplate::parse("plain {text", &params).unwrap().has_params());
    }
}
