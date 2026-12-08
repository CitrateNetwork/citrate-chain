#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{Duration, Instant};

    fn cfg() -> GuardConfig {
        GuardConfig {
            source_burst: 8,
            source_refill: Duration::from_millis(250),
            sender_burst: 2,
            sender_refill: Duration::from_secs(10),
            backoff_base: Duration::from_secs(2),
            backoff_max: Duration::from_secs(60),
            max_entries: 64,
        }
    }

    fn sender(i: u32) -> PublicKey {
        let mut k = [0u8; 32];
        k[..4].copy_from_slice(&i.to_be_bytes());
        k[4] = 0x5e;
        PublicKey::new(k)
    }

    fn peer(name: &str) -> TxSource {
        TxSource::Peer(name.to_string())
    }

    #[test]
    fn per_sender_burst_then_refill() {
        let g = FeeExemptGuard::new(cfg());
        let t0 = Instant::now();
        let s = sender(1);
        assert_eq!(g.admit(&TxSource::Local, &s, t0), Ok(()));
        assert_eq!(g.admit(&TxSource::Local, &s, t0), Ok(()));
        assert_eq!(
            g.admit(&TxSource::Local, &s, t0),
            Err(GuardRefusal::SenderRate)
        );
        assert_eq!(
            g.admit(&TxSource::Local, &s, t0 + Duration::from_secs(9)),
            Err(GuardRefusal::SenderRate)
        );
        assert_eq!(
            g.admit(&TxSource::Local, &s, t0 + Duration::from_secs(10)),
            Ok(())
        );
    }

    #[test]
    fn per_peer_burst_across_senders_and_other_peers_unaffected() {
        let g = FeeExemptGuard::new(cfg());
        let t0 = Instant::now();
        for i in 0..8 {
            assert_eq!(g.admit(&peer("spam"), &sender(i), t0), Ok(()), "{i}");
        }
        assert_eq!(
            g.admit(&peer("spam"), &sender(100), t0),
            Err(GuardRefusal::SourceRate)
        );
        // Another peer has its own bucket.
        assert_eq!(g.admit(&peer("honest"), &sender(200), t0), Ok(()));
        // The spam peer refills at its rate (one per 250 ms).
        assert_eq!(
            g.admit(&peer("spam"), &sender(101), t0 + Duration::from_millis(250)),
            Ok(())
        );
    }

    #[test]
    fn a_source_refusal_does_not_spend_the_senders_token() {
        let g = FeeExemptGuard::new(cfg());
        let t0 = Instant::now();
        for i in 0..8 {
            g.admit(&peer("p"), &sender(i), t0).expect("burst");
        }
        let s = sender(500);
        assert_eq!(g.admit(&peer("p"), &s, t0), Err(GuardRefusal::SourceRate));
        // Both of s's tokens are still there for another path.
        assert_eq!(g.admit(&TxSource::Local, &s, t0), Ok(()));
        assert_eq!(g.admit(&TxSource::Local, &s, t0), Ok(()));
    }

    #[test]
    fn a_revert_backs_off_source_and_sender_exponentially_up_to_the_cap() {
        let g = FeeExemptGuard::new(cfg());
        let t0 = Instant::now();
        let s = sender(7);
        g.record_revert(&peer("p"), &s, t0);
        // 2 s backoff for both the peer and the sender.
        assert_eq!(
            g.admit(&peer("p"), &sender(8), t0 + Duration::from_secs(1)),
            Err(GuardRefusal::SourceBackoff)
        );
        assert_eq!(
            g.admit(&peer("q"), &s, t0 + Duration::from_secs(1)),
            Err(GuardRefusal::SenderBackoff)
        );
        let t1 = t0 + Duration::from_secs(2);
        assert_eq!(g.admit(&peer("p"), &sender(8), t1), Ok(()));
        // Second strike: 4 s; third: 8 s.
        g.record_revert(&peer("p"), &sender(8), t1);
        assert_eq!(
            g.admit(&peer("p"), &sender(9), t1 + Duration::from_secs(3)),
            Err(GuardRefusal::SourceBackoff)
        );
        assert_eq!(
            g.admit(&peer("p"), &sender(9), t1 + Duration::from_secs(4)),
            Ok(())
        );
        // Many strikes saturate at backoff_max.
        let mut t = t1 + Duration::from_secs(4);
        for _ in 0..40 {
            g.record_revert(&peer("r"), &sender(10), t);
            t += Duration::from_millis(1);
        }
        assert_eq!(
            g.admit(&peer("r"), &sender(11), t + Duration::from_secs(59)),
            Err(GuardRefusal::SourceBackoff)
        );
        assert_eq!(
            g.admit(&peer("r"), &sender(11), t + Duration::from_secs(61)),
            Ok(())
        );
    }

    #[test]
    fn strikes_decay_after_a_quiet_period() {
        let g = FeeExemptGuard::new(cfg());
        let t0 = Instant::now();
        for i in 0..5 {
            g.record_revert(&peer("p"), &sender(i), t0);
        }
        // Quiet for 4 x backoff_max: the next strike is a first strike again.
        let later = t0 + Duration::from_secs(240);
        assert_eq!(g.admit(&peer("p"), &sender(50), later), Ok(()));
        g.record_revert(&peer("p"), &sender(51), later);
        assert_eq!(
            g.admit(&peer("p"), &sender(52), later + Duration::from_secs(2)),
            Ok(())
        );
    }

    #[test]
    fn the_tables_stay_bounded_under_fresh_sender_floods() {
        let g = FeeExemptGuard::new(cfg());
        let t0 = Instant::now();
        for i in 0..10_000u32 {
            let t = t0 + Duration::from_millis(u64::from(i));
            let _ = g.admit(&peer(&format!("p{}", i % 97)), &sender(i), t);
            if i % 3 == 0 {
                g.record_revert(&peer(&format!("p{}", i % 89)), &sender(i), t);
            }
        }
        let (sources, senders) = g.entries();
        assert!(sources <= 64, "{sources}");
        assert!(senders <= 64, "{senders}");
    }

    mod props {
        use super::*;
        use proptest::prelude::*;

        proptest! {
            /// Simulation check (owner R6.8): honest bootstrap traffic gets in
            /// under spam. An honest peer submits fresh senders at most at its
            /// own rate; any number of spam peers flood with fresh and repeated
            /// senders and trigger reverts at arbitrary times. Every honest
            /// submission is admitted, and no spam peer gets more than its
            /// burst plus its refill over the run.
            #[test]
            fn honest_bootstrap_traffic_gets_in_under_spam(
                ticks in 1usize..120,
                spam in proptest::collection::vec((0u8..6, 0u32..40, any::<bool>(), any::<bool>()), 0..2_000),
            ) {
                let c = cfg();
                let g = FeeExemptGuard::new(c.clone());
                let t0 = Instant::now();
                let mut spam_iter = spam.iter().cycle();
                let mut admitted_per_spammer = [0u32; 6];
                let per_tick = spam.len() / ticks.max(1) + 1;
                for tick in 0..ticks {
                    let now = t0 + c.source_refill * u32::try_from(tick).expect("ticks");
                    for _ in 0..per_tick {
                        let Some(&(p, s, reuse, revert)) = spam_iter.next() else { break };
                        let src = peer(&format!("spam{p}"));
                        let snd = if reuse { sender(1_000_000 + s) } else {
                            sender(2_000_000 + u32::try_from(tick).expect("t") * 64 + s)
                        };
                        if g.admit(&src, &snd, now).is_ok() {
                            admitted_per_spammer[usize::from(p)] += 1;
                            if revert {
                                g.record_revert(&src, &snd, now);
                            }
                        }
                    }
                    // The honest peer: one fresh sender per refill interval.
                    let honest = sender(3_000_000 + u32::try_from(tick).expect("t"));
                    prop_assert_eq!(g.admit(&peer("honest"), &honest, now), Ok(()), "tick {}", tick);
                }
                let cap = c.source_burst + u32::try_from(ticks).expect("t");
                for (p, n) in admitted_per_spammer.iter().enumerate() {
                    prop_assert!(*n <= cap, "spam peer {} got {} > {}", p, n, cap);
                }
            }
        }
    }
}
