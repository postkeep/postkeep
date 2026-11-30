//! Keeps a capturing test's tracing events from being lost to a parallel test.

/// With one dispatcher alive, tracing takes a callsite's interest from the
/// default of the thread that first reaches it. A test on another thread that
/// gets there first with no subscriber would leave it at "never", and a
/// capture would see nothing. Two idle dispatchers, alive for the whole
/// process, make tracing ask every one. Call it before `set_default`.
pub fn ask_every_dispatcher() {
    static OTHERS: std::sync::OnceLock<[tracing::Dispatch; 2]> = std::sync::OnceLock::new();
    OTHERS.get_or_init(|| {
        [(); 2].map(|()| tracing::Dispatch::new(tracing::subscriber::NoSubscriber::default()))
    });
}
