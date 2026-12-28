use crate::{
    control::Center,
    domain::settings::Settings,
    error::{Fault, Result},
    store::{id, now},
};
use axum::http::StatusCode;
use rand::Rng;
use serde::Serialize;
use std::collections::HashMap;

const MAX_CHALLENGES: usize = 4096;
pub(crate) const URL: &str = "/api/v1/captcha";
const TTL_SECS: i64 = 180;

#[derive(Serialize)]
pub(crate) struct Image {
    id: String,
    svg: String,
    expires_in: i64,
}

#[derive(Default)]
pub(crate) struct Captcha {
    answers: HashMap<String, (String, i64)>,
    failures: HashMap<String, (u32, i64)>,
}

fn make_room<V>(entries: &mut HashMap<String, (V, i64)>, limit: usize, at: i64) {
    entries.retain(|_, (_, expiry)| *expiry > at);
    if entries.len() == limit {
        let oldest = entries
            .iter()
            .min_by_key(|(_, (_, expiry))| expiry)
            .unwrap()
            .0
            .clone();
        entries.remove(&oldest);
    }
}

impl Center {
    pub(crate) async fn issue_captcha(&self) -> Image {
        let Some(redis) = &self.redis else {
            return self.captcha.lock().issue();
        };
        let (image, answer) = Captcha::generate();
        let key = format!("meshtern:captcha:{}", image.id);
        if redis.set_ex(&key, &answer, TTL_SECS as u64).await.is_ok() {
            return image;
        }
        // SET may have succeeded before a disconnect. Never issue the same
        // challenge in two independent stores.
        self.captcha.lock().issue()
    }

    pub(crate) async fn verify_captcha(
        &self,
        id: Option<&str>,
        answer: Option<&str>,
    ) -> Result<()> {
        let id = id.ok_or(Fault(StatusCode::UNAUTHORIZED, "CAPTCHA_REQUIRED"))?;
        {
            let mut captcha = self.captcha.lock();
            if self.redis.is_none() || captcha.answers.contains_key(id) {
                return captcha.verify(id, answer);
            }
        }
        if let Some(redis) = &self.redis
            && let Ok(Some(expected)) = redis.get_del(&format!("meshtern:captcha:{id}")).await
            && answer.map(str::trim) == Some(expected.as_str())
        {
            return Ok(());
        }
        Err(Fault(StatusCode::UNAUTHORIZED, "INVALID_CAPTCHA"))
    }
}

impl Captcha {
    fn generate() -> (Image, String) {
        let mut rng = rand::thread_rng();
        let left = rng.gen_range(10..=49);
        let right = rng.gen_range(1..=9);
        let angle = rng.gen_range(-4..=4);
        let top = rng.gen_range(4..=20);
        let bottom = rng.gen_range(34..=50);
        let svg = format!(
            r##"<svg xmlns="http://www.w3.org/2000/svg" width="180" height="56" viewBox="0 0 180 56">
<rect width="180" height="56" rx="6" fill="#f4f7fb"/>
<path d="M0 {top} Q90 56 180 {top} M0 {bottom} Q90 0 180 {bottom}" fill="none" stroke="#95afcd" stroke-width="2"/>
<text x="90" y="38" transform="rotate({angle} 90 28)" text-anchor="middle" font-family="monospace" font-size="26" font-weight="bold" fill="#142641">{left} + {right} = ?</text>
</svg>"##
        );
        (
            Image {
                id: id(),
                svg,
                expires_in: TTL_SECS,
            },
            (left + right).to_string(),
        )
    }

    pub fn issue(&mut self) -> Image {
        let (image, answer) = Self::generate();
        let at = now();
        make_room(&mut self.answers, MAX_CHALLENGES, at);
        self.answers
            .insert(image.id.clone(), (answer, at + TTL_SECS * 1000));
        image
    }

    pub fn required(&self, settings: &Settings, key: &str) -> bool {
        settings.captcha_mode == "always"
            || settings.captcha_mode == "on_failure"
                && self.failures.get(key).is_some_and(|&(count, expiry)| {
                    count >= settings.captcha_threshold && expiry > now()
                })
    }

    fn verify(&mut self, id: &str, answer: Option<&str>) -> Result<()> {
        if self.answers.remove(id).is_some_and(|(expected, expiry)| {
            expiry > now() && answer.map(str::trim) == Some(expected.as_str())
        }) {
            return Ok(());
        }
        Err(Fault(StatusCode::UNAUTHORIZED, "INVALID_CAPTCHA"))
    }

    pub fn record(&mut self, keys: [String; 2], success: bool) {
        let at = now();
        for key in keys {
            if success {
                self.failures.remove(&key);
                continue;
            }
            if self.failures.len() >= 2 * MAX_CHALLENGES && !self.failures.contains_key(&key) {
                make_room(&mut self.failures, 2 * MAX_CHALLENGES, at);
            }
            let (count, expiry) = self.failures.entry(key).or_default();
            *count = match *expiry > at {
                true => *count + 1,
                false => 1,
            };
            *expiry = at + 900_000;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn expired_challenges_are_unusable_and_the_store_evicts_the_oldest() {
        let mut captcha = Captcha::default();
        let image = captcha.issue();
        let (answer, expiry) = captcha.answers.get_mut(&image.id).unwrap();
        *expiry = now();
        let correct = answer.clone();
        assert!(captcha.verify(&image.id, Some(&correct)).is_err());
        assert!(captcha.answers.is_empty());

        let at = now();
        for i in 0..MAX_CHALLENGES {
            captcha
                .answers
                .insert(i.to_string(), (String::new(), at + 10_000 + i as i64));
        }
        let fresh = captcha.issue();
        assert_eq!(captcha.answers.len(), MAX_CHALLENGES);
        assert!(!captcha.answers.contains_key("0"));
        assert!(captcha.answers.contains_key(&fresh.id));
    }
}
