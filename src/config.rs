//! Configurazione persistente in `~/.config/tastiera-wireless/`.
//! JSON leggibile con permessi privati (dir 0700, file 0600).

use std::collections::HashSet;
use std::path::{Path, PathBuf};

#[cfg(unix)]
use anyhow::Context as _; // per .context() su Result

#[cfg(unix)]
use std::os::unix::ffi::OsStrExt;

#[cfg(unix)]
use libc::{
    AT_FDCWD, O_CLOEXEC, O_DIRECTORY, O_NOCTTY, O_NOFOLLOW, O_NONBLOCK, O_RDONLY, S_IFDIR, S_IFMT,
    S_IFREG, close, fchmod, fstat, openat, renameat,
};

/// Limite di guardia sul file config: `paired_clients` è il campo grande (~150 B
/// per fingerprint), 4 MiB copre migliaia di client; un JSON reale è < 1 KB.
const MAX_CONFIG_BYTES: u64 = 4 * 1024 * 1024;

/// Tentativi massimo di apertura del tmp in save. `TMP_SEQ` è process-wide (nomi
/// collidono tra test paralleli/pid riusato) → retry col contatore successivo.
/// Scelta deliberata: niente unit test con nome tmp plantato, sarebbe flaky.
const MAX_TMP_ATTEMPTS: u32 = 16;

/// Ruolo dell'app sul PC che la ospita.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub enum Role {
    /// Host: questa macchina possiede la tastiera Bluetooth condivisa.
    Host,
    /// Client: questa macchina riceve i tasti dall'host.
    Client,
}

/// Tastiera salvata per l'host (per riaggancio dopo hotplug/restart).
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct SavedDevice {
    pub name: String,
    pub vendor: u16,
    pub product: u16,
}

/// PC già accoppiato verso questo host.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct PairedClient {
    pub name: String,
    /// SHA-256 del certificato DER del client in hex minuscolo (64 caratteri).
    /// Il raggruppamento visivo "a gruppi da 8" è solo per la UI, NON salvarlo così.
    pub fingerprint: String,
}

/// Tutta la configurazione dell'app su questo PC.
#[derive(Debug, Clone, PartialEq, Eq, Default, serde::Serialize, serde::Deserialize)]
#[serde(default)] // schema-evolution friendly: campi mancanti = default (forward-compat)
pub struct Config {
    /// `None` finché l'utente non ha completato il wizard.
    pub role: Option<Role>,
    /// Tastiera condivisa selezionata dall'host (solo per role Host).
    pub shared_keyboard: Option<SavedDevice>,
    /// Nome mostrato dall'host nel discovery (opzionale).
    pub host_name: Option<String>,
    /// Indirizzo host forzato usato dal client quando il broadcast non arriva.
    pub host_addr: Option<String>,
    /// Fingerprint dell'host fissato al primo pairing del client.
    pub host_fingerprint: Option<String>,
    /// Client accoppiati verso questo host (solo per role Host).
    pub paired_clients: Vec<PairedClient>,
}

/// Directory di configurazione pura (testabile senza ambiente): `XDG_CONFIG_HOME`
/// assoluto → `HOME/.config`, altrimenti `None`. Non panica mai.
fn config_dir_from(xdg: Option<&Path>, home: Option<&Path>) -> Option<PathBuf> {
    if let Some(p) = xdg.filter(|p| p.is_absolute()) {
        return Some(p.join("tastiera-wireless"));
    }
    home.filter(|h| h.is_absolute())
        .map(|h| h.join(".config").join("tastiera-wireless"))
}

/// Directory di configurazione reale, se determinabile da XDG/HOME.
pub fn try_config_dir() -> Option<PathBuf> {
    let xdg = std::env::var_os("XDG_CONFIG_HOME").map(PathBuf::from);
    let home = std::env::var_os("HOME").map(PathBuf::from);
    config_dir_from(xdg.as_deref(), home.as_deref())
}

/// Directory di configurazione con panica se l'ambiente non è determinabile.
/// Convenienza per contesti dove HOME è garantito (GUI desktop); la libreria
/// principale usa [`try_config_dir`] e propaga gli errori. `config_dir()` è
/// API richiesta dal piano (Task 12, `Backend::spawn`) ma non usata internamente.
#[allow(clippy::expect_used)] // documentato: solo per ambiente garantito
pub fn config_dir() -> PathBuf {
    try_config_dir().expect("directory di configurazione non determinabile (HOME/XDG_CONFIG_HOME assenti o non assoluti)")
}

/// Messaggio d'errore condiviso quando XDG/HOME non sono determinabili.
const ENV_DIR_ERR: &str =
    "directory di configurazione non determinabile (HOME/XDG_CONFIG_HOME assenti o non assoluti)";

/// Valida un path per l'uso I/O della config: assoluto, non vuoto, non radice,
/// nessun `..`/`.` nei componenti. Evita traversal e scritture fuori posto.
fn validate_dir_for_io(dir: &Path) -> Result<(), anyhow::Error> {
    use std::path::Component;

    if dir.as_os_str().is_empty() {
        anyhow::bail!("path di configurazione vuoto");
    }
    if !dir.is_absolute() {
        anyhow::bail!(
            "path di configurazione relativo (atteso assoluto): {}",
            dir.display()
        );
    }
    if dir.file_name().is_none() {
        anyhow::bail!("path di configurazione è la radice: {}", dir.display());
    }
    for comp in dir.components() {
        match comp {
            Component::ParentDir | Component::CurDir => {
                anyhow::bail!(
                    "path di configurazione contiene '..' o '.': {}",
                    dir.display()
                );
            }
            _ => {}
        }
    }
    Ok(())
}

/// Fingerprint valido: esattamente 64 caratteri hex minuscoli (SHA-256 in hex).
fn is_valid_fingerprint(fp: &str) -> bool {
    fp.len() == 64 && fp.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

/// Limite di lunghezza dei nomi mostrati in UI/discovery e validati sul wire:
/// evita config da 4 MiB pieni di byte che poi viaggiano su datagrammi UDP e
/// nei log, e i frame di sessione. Visibile al crate per i test di confine.
pub(crate) const MAX_NAME_LEN: usize = 128;
/// `host_addr` è un indirizzo host forzato dal client: deve parsearsi come SocketAddr.
fn valid_host_addr(s: &str) -> bool {
    s.parse::<std::net::SocketAddr>().is_ok()
}

/// Limite di numero di client accoppiati su questo host (copre un piccolo parco).
const MAX_PAIRED_CLIENTS: usize = 1024;

/// Caratteri di controllo, direzionali/bidi e formati che possono alterare la
/// visualizzazione in UI/log o introdurre sequenze ANSI/escape. `is_control()`
/// copre solo C0/C1/DEL, non i caratteri invisibili (U+061C ALM, U+202E RLO,
/// U+2066-U+2069, U+206A-U+206F deprecati, U+180E, U+200E/F, U+FEFF, …).
fn is_bidi_or_format(c: char) -> bool {
    matches!(
        c as u32,
        0x061C | 0x180E | 0x200B..=0x200F | 0x202A..=0x202E | 0x2060..=0x206F | 0x2028 | 0x2029
            | 0xFEFF
    )
}

/// Motivo di rifiuto del nome secondo la politica condivisa: config e nomi che
/// viaggiano sui frame di rete (protocollo) usano una sola composizione, così
/// le due regole non possono divergere in futuro.
pub(crate) enum NameIssue {
    /// Oltre [`MAX_NAME_LEN`] byte UTF-8.
    TooLong,
    /// Caratteri di controllo/bidi/formati invisibili.
    BadChars,
}

/// Applica la politica completa dei nomi: `None` se conforme, `Some` del
/// primo motivo di rifiuto (limite, poi caratteri). Fonte unica per config e
/// protocollo.
pub(crate) fn name_issue(name: &str) -> Option<NameIssue> {
    if name.len() > MAX_NAME_LEN {
        return Some(NameIssue::TooLong);
    }
    if name.chars().any(|c| c.is_control() || is_bidi_or_format(c)) {
        return Some(NameIssue::BadChars);
    }
    None
}

/// Nome tastiera/client: entro il limite e senza caratteri di controllo o
/// direzionali (evita injection nei log/UI e spoofing visivo). Il limite è in
/// byte UTF-8, non in caratteri. I messaggi specificano il motivo violato.
fn validate_device_name(name: &str) -> Result<(), anyhow::Error> {
    match name_issue(name) {
        None => Ok(()),
        Some(NameIssue::TooLong) => {
            anyhow::bail!("nome troppo lungo (max {MAX_NAME_LEN} byte UTF-8)");
        }
        Some(NameIssue::BadChars) => {
            anyhow::bail!("il nome contiene caratteri di controllo o direzionali");
        }
    }
}

/// Validazione shared tra load e save. Messaggi con solo campo/indice, MAI il
/// valore grezzo del dato (i fingerprint sono certificati, non secret ma niente
/// leak nei log). Nota: `host_fingerprint` uguale a un fingerprint di client è
/// LEGITIMO (cert host vs cert client): dedupe solo dentro `paired_clients`.
fn validate_config(cfg: &Config) -> Result<(), anyhow::Error> {
    if let Some(name) = &cfg.host_name {
        // host_name viaggia in discovery e viene mostrato/loggato: stesso filtro
        // dei nomi tastiera/client, così niente newline o sequenze ANSI/escape.
        validate_device_name(name).context("host_name")?;
    }
    if let Some(addr) = &cfg.host_addr
        && !valid_host_addr(addr)
    {
        anyhow::bail!("host_addr non è un indirizzo valido (atteso ip:porta)");
    }
    if let Some(dev) = &cfg.shared_keyboard {
        validate_device_name(&dev.name)?;
    }
    // Limite massimo: esattamente MAX_PAIRED_CLIENTS è accettato.
    if cfg.paired_clients.len() > MAX_PAIRED_CLIENTS {
        anyhow::bail!("troppi client accoppiati (max {MAX_PAIRED_CLIENTS})");
    }
    if let Some(fp) = &cfg.host_fingerprint
        && !is_valid_fingerprint(fp)
    {
        anyhow::bail!("host_fingerprint deve essere hex minuscolo di 64 caratteri");
    }
    let mut seen: HashSet<&str> = HashSet::new();
    for (i, c) in cfg.paired_clients.iter().enumerate() {
        if let Err(e) = validate_device_name(&c.name) {
            return Err(e.context(format!("paired_clients[{i}]")));
        }
        if !is_valid_fingerprint(&c.fingerprint) {
            anyhow::bail!(
                "paired_clients[{i}] fingerprint deve essere hex minuscolo di 64 caratteri"
            );
        }
        if !seen.insert(c.fingerprint.as_str()) {
            anyhow::bail!("fingerprint duplicato nel client [{i}]");
        }
    }
    Ok(())
}

/// Legge la config da una directory esplicita; file assente → `Config::default()`.
/// JSON corrotto, fingerprint invalidi o I/O diverso = `Err` (MAI fallback
/// silenzioso: cancellerebbe la configurazione reale al save successivo). Gli
/// errori contengono solo path/indice/riga/colonna, mai il contenuto del file.
/// Campi JSON sconosciuti sono tollerati al load (forward-compat) ma persi al
/// save successivo; ruolo/fingerprint di formato nuovo = `Err` fail-closed,
/// il file non viene mai toccato.
pub fn load_config_from(dir: &Path) -> Result<Config, anyhow::Error> {
    use anyhow::Context as _;

    let file = dir.join("config.json");

    let data = match read_json_from_dir(dir, "config.json", MAX_CONFIG_BYTES) {
        Ok(data) => data,
        Err(e) => {
            // File non esiste: ritorna config default (prima esecuzione).
            if e.chain().any(|c| {
                c.downcast_ref::<std::io::Error>()
                    .is_some_and(|e| e.kind() == std::io::ErrorKind::NotFound)
            }) {
                return Ok(Config::default());
            }
            return Err(e);
        }
    };

    // Errore serde sanitizzato: niente Display (mostrerebbe i valori),
    // solo classe + riga/colonna.
    let c = serde_json::from_slice::<Config>(&data).map_err(|e| {
        anyhow::anyhow!(
            "config non valida in {} ({:?} a riga {}, colonna {})",
            file.display(),
            e.classify(),
            e.line(),
            e.column()
        )
    })?;
    validate_config(&c).with_context(|| format!("config non valida in {}", file.display()))?;
    Ok(c)
}

/// Apre la directory di config con O_NOFOLLOW (rifiuta symlink sul componente
/// finale) e ritenta su EINTR. Ritorna l'fd della dir già verificata come
/// directory reale.
fn open_dirfd(dir: &Path) -> Result<i32, anyhow::Error> {
    use anyhow::{Context as _, bail};

    let cstr = std::ffi::CString::new(dir.as_os_str().as_bytes())
        .map_err(|_| anyhow::anyhow!("path di configurazione contiene NUL: {}", dir.display()))?;
    let flags = O_RDONLY | O_NOFOLLOW | O_DIRECTORY | O_NOCTTY | O_CLOEXEC;

    // Retry su EINTR (segnale consegnato durante l'apertura).
    let fd = loop {
        let fd = unsafe { openat(AT_FDCWD, cstr.as_ptr(), flags) };
        if fd >= 0 {
            break fd;
        }
        let err = std::io::Error::last_os_error();
        if err.raw_os_error() == Some(libc::EINTR) {
            continue;
        }
        match err.raw_os_error() {
            Some(libc::ENOENT) => {
                bail!("directory di configurazione non esiste: {}", dir.display())
            }
            Some(libc::ELOOP) => bail!(
                "{} è un symlink o contiene un loop di symlink",
                dir.display()
            ),
            Some(libc::ENOTDIR) | Some(libc::EISDIR) => {
                bail!("{} non è una directory", dir.display());
            }
            _ => return Err(err).with_context(|| format!("apertura {}", dir.display())),
        }
    };

    // fstat: conferma che sia davvero una directory (O_DIRECTORY dovrebbe
    // garantirlo, ma difensivo).
    let mut stat = std::mem::MaybeUninit::<libc::stat>::zeroed();
    let ret = unsafe { fstat(fd, stat.as_mut_ptr()) };
    if ret < 0 {
        return Err(std::io::Error::last_os_error())
            .with_context(|| format!("fstat {}", dir.display()));
    }
    let st = unsafe { *stat.assume_init_ref() };
    if (st.st_mode & S_IFMT) != S_IFDIR {
        bail!("{} non è una directory", dir.display());
    }

    Ok(fd)
}

/// Legge un file JSON dalla directory di configurazione con le stesse guardie
/// di `load_config_from`: dir verificata come fd, `openat` con O_NOFOLLOW e
/// O_NONBLOCK, `fstat` (solo file regolari), cap di dimensione e read in loop.
fn read_json_from_dir(dir: &Path, name: &str, max_bytes: u64) -> Result<Vec<u8>, anyhow::Error> {
    use anyhow::{Context as _, bail};

    validate_dir_for_io(dir)?;
    let file = dir.join(name);

    let dir_fd = open_dirfd(dir)?;
    let file_fd = open_json_file(dir_fd, name)?;

    // RAII: chiudiamo gli fd automaticamente anche su early-return/error.
    struct FdGuard(i32);
    impl Drop for FdGuard {
        fn drop(&mut self) {
            if self.0 >= 0 {
                unsafe { close(self.0) }; // best-effort, non panica
            }
        }
    }
    let _dir_guard = FdGuard(dir_fd);
    let _file_guard = FdGuard(file_fd);

    // fstat: verifica che sia un file regular e controlla la dimensione.
    let mut stat = std::mem::MaybeUninit::<libc::stat>::zeroed();
    let ret = unsafe { fstat(file_fd, stat.as_mut_ptr()) };
    if ret < 0 {
        return Err(std::io::Error::last_os_error())
            .with_context(|| format!("fstat {}", file.display()));
    }
    let st = unsafe { *stat.assume_init_ref() };

    // Solo file regolari: dir, symlink, FIFO (read bloccherebbe per sempre),
    // socket e device sono tutti rifiutati esplicitamente.
    if (st.st_mode & S_IFMT) != S_IFREG {
        bail!("{} non è un file regolare", file.display());
    }
    // st_size negativo è impossibile su FS sani ma è difensivo: il cast a usize
    // senza controllo causerebbe capacity overflow/abort.
    if st.st_size < 0 || st.st_size > max_bytes as i64 {
        bail!(
            "{} troppo grande ({} byte, limite {}): {}",
            name,
            st.st_size,
            max_bytes,
            file.display()
        );
    }

    // Read in loop con cap esplicito: il file potrebbe essere cresciuto tra fstat e read.
    let mut data = Vec::with_capacity(st.st_size as usize);
    loop {
        let mut buf = [0u8; 64 * 1024];
        let nread = unsafe {
            libc::read(
                file_fd,
                buf.as_mut_ptr().cast::<std::ffi::c_void>(),
                buf.len(),
            )
        };
        if nread < 0 {
            let err = std::io::Error::last_os_error();
            if err.raw_os_error() == Some(libc::EINTR) {
                continue; // EINTR è transiente, riprova.
            }
            return Err(err).with_context(|| format!("lettura {}", file.display()));
        }
        if nread == 0 {
            break; // EOF.
        }
        data.extend_from_slice(&buf[..nread as usize]);
        if data.len() > max_bytes as usize {
            bail!(
                "{} troppo grande durante la lettura ({} byte, limite {}): {}",
                name,
                data.len(),
                max_bytes,
                file.display()
            );
        }
    }

    Ok(data)
}

/// Apre `name` rispetto al fd della dir: O_NOFOLLOW rifiuta symlink,
/// O_NONBLOCK impedisce blocchi su FIFO. Ritorna l'fd del file.
fn open_json_file(dir_fd: i32, name: &str) -> Result<i32, anyhow::Error> {
    use anyhow::{Context as _, bail};

    let cstr = std::ffi::CString::new(name)
        .map_err(|_| anyhow::anyhow!("nome file JSON contiene NUL: {name}"))?;
    let flags = O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC;

    // Retry su EINTR (segnale consegnato durante l'apertura).
    let fd = loop {
        let fd = unsafe { openat(dir_fd, cstr.as_ptr(), flags) };
        if fd >= 0 {
            break fd;
        }
        let err = std::io::Error::last_os_error();
        if err.raw_os_error() == Some(libc::EINTR) {
            continue;
        }
        match err.raw_os_error() {
            Some(libc::ENOENT) => {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::NotFound,
                    format!("{name} non esiste"),
                ))
                .with_context(|| format!("apertura {name}"));
            }
            Some(libc::ELOOP) => bail!("{name} è un symlink: rifiutato"),
            Some(libc::ENOTDIR) | Some(libc::EISDIR) => {
                bail!("{name} non è un file regolare");
            }
            _ => return Err(err).with_context(|| format!("apertura {name}")),
        }
    };

    Ok(fd)
}

/// Scrive la config su una directory esplicita: dir 0700 creata già così, file
/// `config.json` atomico (tmp nella stessa dir + rename), 0600 garantito. Rifiuta
/// in cima config non valida (validazione prima di ogni I/O) e oversized.
pub fn save_config_to(dir: &Path, cfg: &Config) -> Result<(), anyhow::Error> {
    use anyhow::{Context as _, bail};

    validate_dir_for_io(dir)?;
    validate_config(cfg)?; // niente config che load poi rifiuterebbe

    // Serializza prima di toccare il filesystem (niente file parziali su crash).
    let mut data = serde_json::to_vec_pretty(cfg).context("serializzazione config")?;
    data.push(b'\n');
    if data.len() as u64 > MAX_CONFIG_BYTES {
        bail!(
            "config troppo grande ({0} byte, limite {1})",
            data.len(),
            MAX_CONFIG_BYTES
        );
    }

    write_private_file(dir, "config.json", &data)
}

/// Scrive `data` in `dir/name` in modo atomico: dir 0700 creata già così, tmp
/// 0600 nella stessa dir e `renameat` sul nome finale. Usata sia da config.json
/// sia da widget-position.json; il nome del tmp include `name` per non collidere.
fn write_private_file(dir: &Path, name: &str, data: &[u8]) -> Result<(), anyhow::Error> {
    use anyhow::Context as _;
    use std::io::Write;
    use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};

    validate_dir_for_io(dir)?;

    // La dir: se manca la creiamo già 0700 (no finestra 0755 dopo chmod); se
    // esiste dev'essere una directory reale non-symlink e viene stringata a 0700.
    let dir_fd = match open_dirfd(dir) {
        Ok(fd) => fd,
        Err(e) => {
            // Directory non esiste: creiamola con tutti i parent a 0700.
            // `open_dirfd` usa bail! per ENOENT, quindi l'errore è anyhow::Error
            // con un messaggio stringa, non un io::Error nel chain.
            let msg = e.to_string();
            if msg.contains("non esiste") {
                // create_dir_all usa umask, quindi creiamo manualmente ogni
                // componente con permessi 0700 espliciti. Andiamo dal parent più
                // vicino al target fino a trovare il primo ancestor esistente, poi
                // creiamo tutti i componenti mancanti in ordine crescente.
                use std::os::unix::fs::DirBuilderExt;
                let mut missing = Vec::new();
                let mut check: std::path::PathBuf = dir.to_path_buf();
                while !check.exists() {
                    missing.push(check.clone());
                    match check.parent() {
                        Some(p) => check = p.to_path_buf(),
                        None => break,
                    }
                }
                // Creiamo in ordine dal più profondo al più superficiale.
                for comp in missing.iter().rev() {
                    let mut builder = std::fs::DirBuilder::new();
                    builder.mode(0o700);
                    builder.create(comp).ok(); // .ok() perché il parent è già stato creato
                }
                open_dirfd(dir)? // ora esiste, riapriamo per fd-based operations
            } else {
                return Err(e);
            }
        }
    };

    // fchmod sul fd della dir: niente TOCTOU tra symlink_metadata e chmod (se la
    // dir viene sostituita con un symlink tra le due operazioni, il chmod non lo
    // segue). Il mode 0o700 è garantito anche se l'umask ha bit owner.
    let ret = unsafe { fchmod(dir_fd, 0o700) };
    if ret < 0 {
        return Err(std::io::Error::last_os_error())
            .with_context(|| format!("chmod 0700 {}", dir.display()));
    }

    // Nome tmp univoco (pid + contatore) nella STESSA directory del target: il
    // rename è atomico anche tra filesystem che montano /home. Se il target
    // preesiste come symlink, il renameat lo sostituisce senza seguirlo.
    static TMP_SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

    let mut opened: Option<(std::fs::File, PathBuf)> = None;
    let mut last_err: Option<std::io::Error> = None;
    for _ in 0..MAX_TMP_ATTEMPTS {
        let seq = TMP_SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let cand = dir.join(format!(".{name}.tmp.{}.{}", std::process::id(), seq));
        match std::fs::OpenOptions::new()
            .write(true)
            .create_new(true) // niente clobber; su symlink plantato già AlreadyExists, NON lo tocchiamo
            .mode(0o600)
            .open(&cand)
        {
            Ok(f) => {
                opened = Some((f, cand));
                break;
            }
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => last_err = Some(e),
            Err(e) => return Err(e).with_context(|| format!("creazione tmp {}", cand.display())),
        }
    }
    let (mut f, tmp) = opened.ok_or_else(|| {
        anyhow::anyhow!(
            "creazione tmp in {} fallita dopo {} tentativi{}",
            dir.display(),
            MAX_TMP_ATTEMPTS,
            last_err.map(|e| format!(": {}", e)).unwrap_or_default()
        )
    })?;

    // Da qui il tmp esiste ed è nostro: cleanup best-effort solo su errore.
    let result = (|| -> anyhow::Result<()> {
        f.set_permissions(std::fs::Permissions::from_mode(0o600))
            .with_context(|| format!("chmod 0600 {}", tmp.display()))?;
        f.write_all(data).context("scrittura tmp")?;
        f.sync_all().context("sync tmp")?;
        drop(f);

        // renameat rispetto al fd della dir: niente TOCTOU tra la verifica e il
        // rename, e il componente finale viene sostituito senza seguirlo.
        let tmp_cstr = std::ffi::CString::new(tmp.as_os_str().as_bytes())
            .map_err(|_| anyhow::anyhow!("tmp contiene NUL: {}", tmp.display()))?;
        let target_cstr = std::ffi::CString::new(name)
            .map_err(|_| anyhow::anyhow!("nome file JSON contiene NUL: {name}"))?;
        let ret = unsafe { renameat(dir_fd, tmp_cstr.as_ptr(), dir_fd, target_cstr.as_ptr()) };
        if ret < 0 {
            return Err(std::io::Error::last_os_error())
                .with_context(|| format!("rename atomico {}", tmp.display()));
        }

        // fsync della directory best-effort (durabilità della entry): riusiamo il
        // dirfd già aperto invece di riaprire la dir via path. Il fd viene chiuso
        // al drop del File, quindi niente doppio close.
        let f: std::fs::File = unsafe { std::os::unix::io::FromRawFd::from_raw_fd(dir_fd) };
        let _ = f.sync_all();
        Ok(())
    })();
    if result.is_err() {
        let _ = std::fs::remove_file(&tmp); // cleanup best-effort, mai errore finale
    }
    result
}

/// Legge la config dalla directory di configurazione reale. `Err` se l'ambiente
/// (XDG/HOME) non è determinabile: MAI usare la cwd, MAI panicare qui.
pub fn load_config() -> Result<Config, anyhow::Error> {
    let dir = try_config_dir().ok_or_else(|| anyhow::anyhow!(ENV_DIR_ERR))?;
    load_config_from(&dir)
}

/// Scrive la config nella directory di configurazione reale. `Err` se l'ambiente
/// (XDG/HOME) non è determinabile: MAI usare la cwd, MAI panicare qui.
pub fn save_config(cfg: &Config) -> Result<(), anyhow::Error> {
    let dir = try_config_dir().ok_or_else(|| anyhow::anyhow!(ENV_DIR_ERR))?;
    save_config_to(&dir, cfg)
}

/// Posizione del quadratino in pixel fisici rispetto al desktop virtuale.
/// File dedicato, letto/scritto solo dalla UI: `config.json` resta del backend.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(default)]
pub struct WidgetPosition {
    pub x: i32,
    pub y: i32,
}

const MAX_WIDGET_POS: i32 = 100_000;
const MAX_WIDGET_POSITION_BYTES: u64 = 4096;
const WIDGET_POSITION_FILE: &str = "widget-position.json";

impl WidgetPosition {
    /// Coordinate entro ±100_000: scarta valori assurdi (e non usa `abs()`,
    /// che overflowa su `i32::MIN`).
    pub fn is_valid(&self) -> bool {
        self.x >= -MAX_WIDGET_POS
            && self.x <= MAX_WIDGET_POS
            && self.y >= -MAX_WIDGET_POS
            && self.y <= MAX_WIDGET_POS
    }
}

/// Legge la posizione del quadratino: file assente o ambiente non determinabile →
/// `None`; JSON corrotto, symlink o coordinate fuori intervallo → `warn!` e `None`
/// (al prossimo salvataggio il file viene riscritto).
pub fn load_widget_position_from(dir: &Path) -> Option<WidgetPosition> {
    if !dir.is_dir() {
        return None; // primo avvio: cartella ancora da creare
    }

    let data = match read_json_from_dir(dir, WIDGET_POSITION_FILE, MAX_WIDGET_POSITION_BYTES) {
        Ok(data) => data,
        Err(e) => {
            if e.chain().any(|c| {
                c.downcast_ref::<std::io::Error>()
                    .is_some_and(|e| e.kind() == std::io::ErrorKind::NotFound)
            }) {
                return None;
            }
            tracing::warn!(%e, "posizione del quadratino non leggibile");
            return None;
        }
    };

    match serde_json::from_slice::<WidgetPosition>(&data) {
        Ok(pos) if pos.is_valid() => Some(pos),
        Ok(_) => {
            tracing::warn!("posizione del quadratino fuori intervallo: ignorata");
            None
        }
        Err(e) => {
            tracing::warn!(classe = ?e.classify(), "JSON della posizione del quadratino non valido");
            None
        }
    }
}

/// Salva la posizione del quadratino in modo atomico. Rifiuta coordinate
/// invalide prima di ogni I/O.
pub fn save_widget_position_to(dir: &Path, pos: WidgetPosition) -> Result<(), anyhow::Error> {
    use anyhow::Context as _;

    if !pos.is_valid() {
        anyhow::bail!("posizione del quadratino fuori intervallo");
    }
    let data = serde_json::to_vec(&pos).context("serializzazione posizione quadratino")?;
    write_private_file(dir, WIDGET_POSITION_FILE, &data)
}

/// Posizione dalla directory di configurazione reale, se determinabile.
pub fn load_widget_position() -> Option<WidgetPosition> {
    try_config_dir().and_then(|dir| load_widget_position_from(&dir))
}

/// Scrive la posizione nella directory di configurazione reale.
pub fn save_widget_position(pos: WidgetPosition) -> Result<(), anyhow::Error> {
    let dir = try_config_dir().ok_or_else(|| anyhow::anyhow!(ENV_DIR_ERR))?;
    save_widget_position_to(&dir, pos)
}

/// Lingua dell'interfaccia. Default inglese; il valore viene scelto
/// dall'utente nelle Impostazioni e salvato in un file dedicato della UI.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Language {
    #[default]
    En,
    It,
}

const LANGUAGE_FILE: &str = "language.json";
const MAX_LANGUAGE_BYTES: u64 = 4096;

/// Legge la lingua: file assente → `En` senza log; JSON corrotto o errore
/// I/O (incluso symlink) → `warn!` e `En`.
pub fn load_language_from(dir: &Path) -> Language {
    if !dir.is_dir() {
        return Language::En;
    }

    let data = match read_json_from_dir(dir, LANGUAGE_FILE, MAX_LANGUAGE_BYTES) {
        Ok(data) => data,
        Err(e) => {
            if e.chain().any(|c| {
                c.downcast_ref::<std::io::Error>()
                    .is_some_and(|e| e.kind() == std::io::ErrorKind::NotFound)
            }) {
                return Language::En;
            }
            tracing::warn!(%e, "lingua dell'interfaccia non leggibile");
            return Language::En;
        }
    };

    match serde_json::from_slice::<Language>(&data) {
        Ok(lang) => lang,
        Err(e) => {
            tracing::warn!(classe = ?e.classify(), "JSON della lingua non valido");
            Language::En
        }
    }
}

/// Salva la lingua in modo atomico con permessi privati.
pub fn save_language_to(dir: &Path, lang: Language) -> Result<(), anyhow::Error> {
    use anyhow::Context as _;

    let data = serde_json::to_vec(&lang).context("serializzazione lingua")?;
    write_private_file(dir, LANGUAGE_FILE, &data)
}

/// Lingua dalla directory di configurazione reale, se determinabile.
pub fn load_language() -> Language {
    try_config_dir().map_or(Language::En, |dir| load_language_from(&dir))
}

/// Scrive la lingua nella directory di configurazione reale.
pub fn save_language(lang: Language) -> Result<(), anyhow::Error> {
    let dir = try_config_dir().ok_or_else(|| anyhow::anyhow!(ENV_DIR_ERR))?;
    save_language_to(&dir, lang)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_config_is_unconfigured() {
        assert_eq!(Config::default().role, None);
    }

    #[test]
    fn roundtrip_config_in_tempdir() {
        let d = tempfile::tempdir().unwrap();
        let c = Config {
            role: Some(Role::Host),
            shared_keyboard: Some(SavedDevice {
                name: "Keyboard K780 Keyboard".into(),
                vendor: 0x046d,
                product: 0xb35b,
            }),
            ..Config::default()
        };
        save_config_to(d.path(), &c).unwrap();
        assert_eq!(load_config_from(d.path()).unwrap(), c);
    }

    #[test]
    fn missing_file_returns_default() {
        let d = tempfile::tempdir().unwrap();
        let c = load_config_from(d.path()).unwrap();
        assert_eq!(c, Config::default());
    }

    /// Forward-compat: campi sconosciuti e/o mancanti → caricato senza errore.
    /// (Niente unit test su env: `set_var` è unsafe in edition 2024 e racea tra
    /// i test paralleli; il ramo "ambiente indefinito" di load/save è coperto da
    /// `config_dir_from`/`try_config_dir`.)
    #[test]
    fn forward_compat_unknown_and_missing_fields() {
        let d = tempfile::tempdir().unwrap();
        std::fs::write(d.path().join("config.json"), b"{}").unwrap();
        assert_eq!(load_config_from(d.path()).unwrap(), Config::default());

        std::fs::write(
            d.path().join("config.json"),
            br#"{"role": null, "campo_futuro": {"x": 1}}"#,
        )
        .unwrap();
        assert_eq!(load_config_from(d.path()).unwrap(), Config::default());
    }

    /// Concatena tutta la catena degli errori: `to_string()` di anyhow mostra solo
    /// il contesto più esterno, e i test verificano sia il messaggio interno (indice)
    /// sia l'assenza del valore grezzo su tutta la catena.
    fn full_chain(err: &anyhow::Error) -> String {
        let mut msg = err.to_string();
        // anyhow::Error si dereferenzia in &dyn StdError; seguiamo poi .source().
        let mut cur: Option<&dyn std::error::Error> = Some(&**err);
        while let Some(src) = cur.and_then(|e| e.source()) {
            msg.push_str(" | ");
            msg.push_str(&src.to_string());
            cur = Some(src);
        }
        msg
    }

    /// Fingerprint invalidi rifiutati a load; l'errore non contiene il valore.
    #[test]
    fn invalid_fingerprints_rejected() {
        let d = tempfile::tempdir().unwrap();
        let cases: Vec<Config> = vec![
            Config {
                host_fingerprint: Some("A".repeat(64)),
                ..Config::default()
            },
            Config {
                paired_clients: vec![PairedClient {
                    name: "x".into(),
                    fingerprint: "a".repeat(63),
                }],
                ..Config::default()
            },
            Config {
                paired_clients: vec![PairedClient {
                    name: "x".into(),
                    fingerprint: "g".repeat(64),
                }],
                ..Config::default()
            },
        ];
        // anyhow: to_string() mostra solo il contesto più esterno; cateniamo tutta la
        // catena per verificare sia l'indice che l'assenza del valore grezzo.
        for c in cases {
            std::fs::write(
                d.path().join("config.json"),
                serde_json::to_vec(&c).unwrap(),
            )
            .unwrap();
            let err = load_config_from(d.path()).expect_err("fingerprint invalido");
            let msg = full_chain(&err);
            assert!(
                !msg.contains(&"A".repeat(16)),
                "errore non deve leakare il fingerprint: {msg}"
            );
            assert!(
                !msg.contains(&"g".repeat(16)),
                "errore non deve leakare il fingerprint: {msg}"
            );
            std::fs::remove_file(d.path().join("config.json")).unwrap();
        }
    }

    /// Fingerprint duplicati tra client → Err; host==client invece è legittimo.
    #[test]
    fn duplicate_paired_fingerprints_rejected() {
        let d = tempfile::tempdir().unwrap();
        let c = Config {
            paired_clients: vec![
                PairedClient {
                    name: "A".into(),
                    fingerprint: "a".repeat(64),
                },
                PairedClient {
                    name: "B".into(),
                    fingerprint: "a".repeat(64),
                },
            ],
            ..Config::default()
        };
        // Il save rifiuterebbe la config con duplicati (validate_config): verifichiamo il load.
        std::fs::write(
            d.path().join("config.json"),
            serde_json::to_vec(&c).unwrap(),
        )
        .unwrap();
        let err = load_config_from(d.path()).expect_err("duplicati");
        let msg = full_chain(&err); // to_string() mostra solo il contesto più esterno
        assert!(
            msg.contains('[') && msg.contains(']'),
            "indice nel messaggio: {msg}"
        );
        assert!(!msg.contains(&"a".repeat(16)));

        // Stesso fingerprint host e client: cert diversi, nessuna duplicazione.
        let ok = Config {
            host_fingerprint: Some("a".repeat(64)),
            paired_clients: vec![PairedClient {
                name: "A".into(),
                fingerprint: "a".repeat(64),
            }],
            ..Config::default()
        };
        save_config_to(d.path(), &ok).unwrap();
        assert!(load_config_from(d.path()).is_ok());
    }

    /// `config.json` symlink → rifiutato a load, target esterno intatto.
    #[cfg(unix)]
    #[test]
    fn config_json_symlink_rejected() {
        use std::os::unix::fs::symlink;
        let d = tempfile::tempdir().unwrap();
        let outside = tempfile::tempdir().unwrap();
        let target = outside.path().join("config.json");
        std::fs::write(&target, b"{}").unwrap();
        symlink(&target, d.path().join("config.json")).unwrap();

        load_config_from(d.path()).expect_err("symlink");
        assert!(target.is_file()); // nessuna scrittura/traversal fuori dalla dir
    }

    /// `config.json` directory → rifiutato a load.
    #[test]
    fn config_json_directory_rejected() {
        let d = tempfile::tempdir().unwrap();
        std::fs::create_dir(d.path().join("config.json")).unwrap();
        assert!(load_config_from(d.path()).is_err());
    }

    /// Directory via symlink: save rifiutato, target non toccato (nessun chmod).
    #[cfg(unix)]
    #[test]
    fn save_into_symlinked_dir_rejected() {
        use std::os::unix::fs::{PermissionsExt, symlink};
        let outside = tempfile::tempdir().unwrap();
        // Tutto dentro la tempdir: mai toccare il genitore (/tmp condiviso).
        let target = outside.path().join("target");
        std::fs::create_dir(&target).unwrap();
        std::fs::set_permissions(&target, std::fs::Permissions::from_mode(0o755)).unwrap();
        let link = outside.path().join("link");
        symlink(target.as_path(), &link).unwrap();

        assert!(save_config_to(&link, &Config::default()).is_err());
        assert!(!target.join("config.json").exists());
        // Il rifiuto precede ogni chmod: il target resta com'era.
        let md = std::fs::metadata(&target).unwrap();
        assert_eq!(md.permissions().mode() & 0o777, 0o755);
    }

    /// Se config.json preesiste come symlink al momento del save, il rename lo
    /// rimpiazza senza seguirlo: link sostituito da file regular 0600, target
    /// esterno intatto (contenuto e permessi).
    #[cfg(unix)]
    #[test]
    fn save_over_existing_symlink_replaces_link() {
        use std::os::unix::fs::{PermissionsExt, symlink};
        let d = tempfile::tempdir().unwrap();
        let outside = tempfile::tempdir().unwrap();
        let target = outside.path().join("target.json");
        std::fs::write(&target, br#"{"target": "intatto"}"#).unwrap();
        std::fs::set_permissions(&target, std::fs::Permissions::from_mode(0o644)).unwrap();
        symlink(&target, d.path().join("config.json")).unwrap();

        let saved = Config {
            role: Some(Role::Host),
            host_name: Some("pc".into()),
            ..Config::default()
        };
        save_config_to(d.path(), &saved).unwrap();

        // Il link è stato sostituito da un file regular (rename(2) non segue mai
        // il componente finale); il target non è stato toccato.
        let meta = std::fs::symlink_metadata(d.path().join("config.json")).unwrap();
        assert!(meta.is_file() && !meta.is_symlink());
        assert_eq!(std::fs::read(&target).unwrap(), br#"{"target": "intatto"}"#);
        let tperm = std::fs::symlink_metadata(&target)
            .unwrap()
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(tperm, 0o644, "i permessi del target devono restare intatti");

        // Rileggiamo quello che abbiamo scritto.
        assert_eq!(load_config_from(d.path()).unwrap(), saved);
    }

    /// Path vuota/relativa/radice con '..': rifiutati prima di ogni accesso FS.
    #[test]
    fn unsafe_paths_rejected() {
        let d = tempfile::tempdir().unwrap();
        let cases: Vec<PathBuf> = vec![
            PathBuf::new(),
            PathBuf::from("rel"),
            PathBuf::from("."),
            PathBuf::from("/"),
            d.path().join(".."), // join ".." → componente ParentDir anche se il dir esiste
        ];
        for p in cases {
            assert!(
                load_config_from(&p).is_err(),
                "load di {:?} deve fallire",
                p
            );
            assert!(
                save_config_to(&p, &Config::default()).is_err(),
                "save di {:?} deve fallire",
                p
            );
        }
    }

    /// File config oltre il cap: rifiutato a load con size nel messaggio.
    #[test]
    fn oversized_config_rejected() {
        let d = tempfile::tempdir().unwrap();
        std::fs::write(
            d.path().join("config.json"),
            format!(
                r#"{{"host_name": "{}"}}"#,
                "a".repeat(MAX_CONFIG_BYTES as usize)
            ),
        )
        .unwrap();
        let msg = load_config_from(d.path())
            .expect_err("troppo grande")
            .to_string();
        assert!(
            msg.contains(&MAX_CONFIG_BYTES.to_string()),
            "size nel messaggio: {msg}"
        );
    }

    /// Config oversized rifiutata in save prima di ogni I/O (dir vuota dopo).
    #[test]
    fn oversized_config_save_rejected() {
        let d = tempfile::tempdir().unwrap();
        let c = Config {
            host_name: Some("a".repeat(5 * 1024 * 1024)),
            ..Config::default()
        };
        assert!(save_config_to(d.path(), &c).is_err());
        assert_eq!(std::fs::read_dir(&d).unwrap().count(), 0); // niente file né tmp creati
    }

    /// Nomi oltre MAX_NAME_LEN rifiutati sia a load (config già scritta) sia a
    /// save (niente file né tmp creati): host_name, shared_keyboard.name e
    /// paired_clients[i].name coperti.
    #[test]
    fn oversized_names_rejected() {
        let d = tempfile::tempdir().unwrap();
        let long: String = "x".repeat(MAX_NAME_LEN + 1);

        // Load: config.json con host_name troppo lungo → Err con il limite nel msg.
        std::fs::write(
            d.path().join("config.json"),
            serde_json::to_vec(&Config {
                host_name: Some(long.clone()),
                ..Config::default()
            })
            .unwrap(),
        )
        .unwrap();
        // to_string() mostra solo il contesto più esterno; full_chain arriva
        // alla causa valida con il limite.
        let err = load_config_from(d.path()).expect_err("host_name troppo lungo");
        let msg = full_chain(&err);
        assert!(
            msg.contains(&MAX_NAME_LEN.to_string()),
            "limite nel messaggio: {msg}"
        );

        // Save con lo stesso caso → Err prima di ogni I/O, dir vuota.
        assert!(
            save_config_to(
                d.path(),
                &Config {
                    host_name: Some(long.clone()),
                    ..Config::default()
                }
            )
            .is_err()
        );
        std::fs::remove_file(d.path().join("config.json")).unwrap();

        // Device name (shared_keyboard e client accoppiato): load e save.
        for cfg in [
            Config {
                shared_keyboard: Some(SavedDevice {
                    name: long.clone(),
                    vendor: 1,
                    product: 2,
                }),
                ..Config::default()
            },
            Config {
                paired_clients: vec![PairedClient {
                    name: long,
                    fingerprint: "a".repeat(64),
                }],
                ..Config::default()
            },
        ] {
            assert!(save_config_to(d.path(), &cfg).is_err());
            assert_eq!(std::fs::read_dir(&d).unwrap().count(), 0); // niente file né tmp residuo

            std::fs::write(
                d.path().join("config.json"),
                serde_json::to_vec(&cfg).unwrap(),
            )
            .unwrap();
            assert!(load_config_from(d.path()).is_err());
            std::fs::remove_file(d.path().join("config.json")).unwrap();
        }
    }

    /// Nome esattamente al limite [`MAX_NAME_LEN`] accettato, un byte oltre
    /// rifiutato: confina il valore condiviso con quello verificato lato
    /// protocollo (`validate_peer_name`/`validate`). Include un round-trip
    /// completo save→load del nome al limite.
    #[test]
    fn name_boundary_exact_len() {
        let ok: String = "x".repeat(MAX_NAME_LEN);
        validate_device_name(&ok).expect("nome esatto a MAX_NAME_LEN deve passare");
        validate_device_name(&format!("{ok}x"))
            .expect_err("un byte oltre il limite deve essere rifiutato");

        // Round-trip completo: un nome al limite sopravvive a save→load.
        let d = tempfile::tempdir().unwrap();
        let cfg = Config {
            host_name: Some(ok.clone()),
            ..Config::default()
        };
        save_config_to(d.path(), &cfg).expect("salvataggio con nome al limite");
        let loaded = load_config_from(d.path()).expect("ricarico con nome al limite");
        assert_eq!(loaded.host_name.as_deref(), Some(ok.as_str()));
    }

    /// Save rifiuta fingerprint invalidi (config che load rileggerebbe male):
    /// nessun config.json creato.
    #[test]
    fn save_rejects_invalid_fingerprint() {
        let d = tempfile::tempdir().unwrap();
        let c = Config {
            host_fingerprint: Some("A".repeat(64)),
            ..Config::default()
        };
        assert!(save_config_to(d.path(), &c).is_err());
        assert_eq!(std::fs::read_dir(&d).unwrap().count(), 0);
    }

    /// Deserializzazione con valore non atteso (ruolo sconosciuto): errore con
    /// classe/riga/colonna, MAI il valore grezzo.
    #[test]
    fn sanitized_deser_error_leaks_no_value() {
        let d = tempfile::tempdir().unwrap();
        std::fs::write(d.path().join("config.json"), br#"{"role": "Admin"}"#).unwrap();
        let msg = load_config_from(d.path())
            .expect_err("ruolo invalido")
            .to_string();
        assert!(
            !msg.contains("Admin"),
            "nessun valore grezzo negli errori: {msg}"
        );
    }

    /// `config_dir_from` è puro e non panica: ambiente presente → Some,
    /// assenza/relativo → None, MAI un path relativo (no cwd).
    #[test]
    fn config_dir_never_uses_cwd() {
        assert_eq!(config_dir_from(None, None), None);
        assert_eq!(config_dir_from(Some(Path::new("relative")), None), None);
        assert_eq!(config_dir_from(None, Some(Path::new("relative"))), None);
        let xdg = PathBuf::from("/xdg");
        let home = PathBuf::from("/home/u");
        assert_eq!(
            config_dir_from(Some(&xdg), Some(&home)),
            Some(xdg.join("tastiera-wireless"))
        );
        assert_eq!(
            config_dir_from(Some(&xdg), None),
            Some(xdg.join("tastiera-wireless"))
        );
        assert_eq!(
            config_dir_from(None, Some(&home)),
            Some(home.join(".config").join("tastiera-wireless"))
        );
        assert_eq!(
            config_dir_from(Some(Path::new("relative")), Some(&home)),
            Some(home.join(".config").join("tastiera-wireless"))
        );
    }

    #[cfg(unix)]
    #[test]
    fn saved_files_are_private() {
        use std::os::unix::fs::PermissionsExt;
        let d = tempfile::tempdir().unwrap();
        save_config_to(d.path(), &Config::default()).unwrap();
        let meta = std::fs::metadata(d.path()).unwrap();
        assert_eq!(meta.permissions().mode() & 0o777, 0o700);
        let file = d.path().join("config.json");
        let fmeta = std::fs::metadata(&file).unwrap();
        // Maschera 0o777: come negli altri test, così una modalità con bit extra
        // fuori da 0600 viene segnalata invece di passare silenziosamente.
        assert_eq!(fmeta.permissions().mode() & 0o777, 0o600);
    }

    /// Permessi stretti anche se dir e file preesistono più permissivi; nessun
    /// tmp residuo; il contenuto sostituito si ricarica esattamente.
    #[cfg(unix)]
    #[test]
    fn tightens_preexisting_wide_permissions() {
        use std::os::unix::fs::PermissionsExt;
        let d = tempfile::tempdir().unwrap();
        let nested = d.path().join("tastiera-wireless");
        std::fs::create_dir(&nested).unwrap();
        std::fs::set_permissions(&nested, std::fs::Permissions::from_mode(0o755)).unwrap();
        let file = nested.join("config.json");
        std::fs::write(&file, br#"{"role": "Client"}"#).unwrap();
        std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o644)).unwrap();

        let saved = Config {
            role: Some(Role::Host),
            host_name: Some("x".into()),
            ..Config::default()
        };
        save_config_to(&nested, &saved).unwrap();

        assert_eq!(
            std::fs::metadata(&nested).unwrap().permissions().mode() & 0o777,
            0o700
        );
        assert_eq!(
            std::fs::metadata(&file).unwrap().permissions().mode() & 0o777,
            0o600
        );
        let names: Vec<String> = std::fs::read_dir(&nested)
            .unwrap()
            .map(|e| e.unwrap().file_name().into_string().unwrap())
            .collect();
        assert_eq!(names, vec!["config.json".to_string()]);
        assert_eq!(load_config_from(&nested).unwrap(), saved); // niente Corruption silenziosa
    }

    /// Directory annidata inesistente: creata con tutti i parent a 0700 e il
    /// file a 0600.
    #[cfg(unix)]
    #[test]
    fn directory_is_created_if_missing() {
        use std::os::unix::fs::PermissionsExt;
        let d = tempfile::tempdir().unwrap();
        let sub = d.path().join("a").join("b");
        save_config_to(&sub, &Config::default()).unwrap();
        assert!(sub.join("config.json").is_file());
        for p in [d.path().join("a"), sub.clone()] {
            let m = std::fs::metadata(&p).unwrap();
            assert_eq!(
                m.permissions().mode() & 0o777,
                0o700,
                "{} non è 0700",
                p.display()
            );
        }
    }

    /// JSON corrotto = errore esplicito, NON default silenzioso (che distruggerebbe
    /// fingerprint/client già accoppiati al salvataggio successivo); niente
    /// contenuto grezzo nell'errore.
    #[test]
    fn corrupt_json_is_an_error_not_default() {
        let d = tempfile::tempdir().unwrap();
        std::fs::write(d.path().join("config.json"), b"{not json").unwrap();
        let msg = load_config_from(d.path())
            .expect_err("corrotto")
            .to_string();
        assert!(!msg.contains("{not json"));
    }

    /// Roundtrip completo: ogni campo (incl. client accoppiati e caratteri vari)
    /// sopravvive a save→load, così i nomi dei campi JSON sono fissati prima dei
    /// Task 3/12/13.
    #[test]
    fn full_config_roundtrip() {
        let d = tempfile::tempdir().unwrap();
        let c = Config {
            role: Some(Role::Client),
            shared_keyboard: None,
            host_name: Some("PC HOST".into()),
            host_addr: Some("192.168.1.11:9043".into()),
            host_fingerprint: Some("ab".repeat(32)), // hex minuscolo valido
            paired_clients: vec![
                PairedClient {
                    name: "PC-1 'quotato' 🎹".into(),
                    fingerprint: "a".repeat(64),
                },
                PairedClient {
                    name: String::new(),
                    fingerprint: "b".repeat(64),
                }, // nome vuoto accettato (solo display)
            ],
        };
        save_config_to(d.path(), &c).unwrap();
        assert_eq!(load_config_from(d.path()).unwrap(), c);
    }

    /// Caratteri di controllo/bidi/formati in host_name, shared_keyboard.name e
    /// paired_clients[i].name: rifiutati sia a load (config già scritta) sia a
    /// save (niente file né tmp creati). Coprono il gap C0/C1/DEL vs U+200B–U+FEFF.
    #[test]
    fn control_and_bidi_names_rejected() {
        let d = tempfile::tempdir().unwrap();
        // Caratteri di controllo (C0, C1, DEL) e bidi/formati che is_control() non copre.
        let bad_chars: Vec<char> = vec![
            '\t', '\n', '\r', '\x0b', '\x0c', '\x7f', '\u{061C}', '\u{180E}', '\u{200B}',
            '\u{2028}', '\u{202E}', '\u{206F}', '\u{FEFF}',
        ];

        for c in &bad_chars {
            let bad_name = format!("pc{}nome", c); // un carattere basta a violare il filtro

            // host_name: load e save.
            std::fs::write(
                d.path().join("config.json"),
                serde_json::to_vec(&Config {
                    host_name: Some(bad_name.clone()),
                    ..Config::default()
                })
                .unwrap(),
            )
            .unwrap();
            assert!(load_config_from(d.path()).is_err(), "host_name con {:?}", c);
            std::fs::remove_file(d.path().join("config.json")).unwrap();

            assert!(
                save_config_to(
                    d.path(),
                    &Config {
                        host_name: Some(bad_name.clone()),
                        ..Config::default()
                    }
                )
                .is_err()
            );
            assert_eq!(std::fs::read_dir(&d).unwrap().count(), 0); // niente file né tmp residuo

            // shared_keyboard.name: load e save.
            std::fs::write(
                d.path().join("config.json"),
                serde_json::to_vec(&Config {
                    shared_keyboard: Some(SavedDevice {
                        name: bad_name.clone(),
                        vendor: 1,
                        product: 2,
                    }),
                    ..Config::default()
                })
                .unwrap(),
            )
            .unwrap();
            assert!(
                load_config_from(d.path()).is_err(),
                "shared_keyboard.name con {:?}",
                c
            );
            std::fs::remove_file(d.path().join("config.json")).unwrap();

            assert!(
                save_config_to(
                    d.path(),
                    &Config {
                        shared_keyboard: Some(SavedDevice {
                            name: bad_name.clone(),
                            vendor: 1,
                            product: 2
                        }),
                        ..Config::default()
                    }
                )
                .is_err()
            );
            assert_eq!(std::fs::read_dir(&d).unwrap().count(), 0);

            // paired_clients[i].name: load e save.
            std::fs::write(
                d.path().join("config.json"),
                serde_json::to_vec(&Config {
                    paired_clients: vec![PairedClient {
                        name: bad_name.clone(),
                        fingerprint: "a".repeat(64),
                    }],
                    ..Config::default()
                })
                .unwrap(),
            )
            .unwrap();
            assert!(
                load_config_from(d.path()).is_err(),
                "paired_clients[0].name con {:?}",
                c
            );
            std::fs::remove_file(d.path().join("config.json")).unwrap();

            assert!(
                save_config_to(
                    d.path(),
                    &Config {
                        paired_clients: vec![PairedClient {
                            name: bad_name.clone(),
                            fingerprint: "a".repeat(64)
                        }],
                        ..Config::default()
                    }
                )
                .is_err()
            );
            assert_eq!(std::fs::read_dir(&d).unwrap().count(), 0);
        }
    }

    /// `host_addr` invalido: rifiutato sia a load (config già scritta) sia a save.
    #[test]
    fn invalid_host_addr_rejected() {
        let d = tempfile::tempdir().unwrap();
        let bad_addrs = vec![
            "",
            "non è un ip",
            "192.168.1",
            "192.168.1.256:9043",
            "192.168.1.1:",
            ":9043",
        ];

        for addr in &bad_addrs {
            // Load: config.json con host_addr invalido → Err.
            std::fs::write(
                d.path().join("config.json"),
                serde_json::to_vec(&Config {
                    host_addr: Some(addr.to_string()),
                    ..Config::default()
                })
                .unwrap(),
            )
            .unwrap();
            assert!(load_config_from(d.path()).is_err(), "host_addr {:?}", addr);
            std::fs::remove_file(d.path().join("config.json")).unwrap();

            // Save: stesso caso → Err prima di ogni I/O, dir vuota.
            assert!(
                save_config_to(
                    d.path(),
                    &Config {
                        host_addr: Some(addr.to_string()),
                        ..Config::default()
                    }
                )
                .is_err()
            );
            assert_eq!(std::fs::read_dir(&d).unwrap().count(), 0); // niente file né tmp residuo
        }

        // host_addr valido: accettato.
        let ok = Config {
            host_addr: Some("192.168.1.11:9043".into()),
            ..Config::default()
        };
        save_config_to(d.path(), &ok).unwrap();
        assert_eq!(load_config_from(d.path()).unwrap(), ok);
    }

    /// Limite `MAX_PAIRED_CLIENTS`: esattamente MAX è accettato, MAX+1 rifiutato.
    #[test]
    fn max_paired_clients_boundary() {
        let d = tempfile::tempdir().unwrap();

        // Esattamente MAX_PAIRED_CLIENTS: accettato (save e load).
        // Ogni fingerprint deve essere unico: usiamo un hex deterministico.
        let at_max: Vec<PairedClient> = (0..MAX_PAIRED_CLIENTS)
            .map(|i| {
                let mut f = format!("{:016x}", i);
                while f.len() < 64 {
                    let doubled = f.clone();
                    f.push_str(&doubled);
                }
                PairedClient {
                    name: format!("c{i}"),
                    fingerprint: f.chars().take(64).collect(),
                }
            })
            .collect();
        let cfg_at_max = Config {
            paired_clients: at_max,
            ..Config::default()
        };
        save_config_to(d.path(), &cfg_at_max).unwrap();
        assert_eq!(
            load_config_from(d.path()).unwrap().paired_clients.len(),
            MAX_PAIRED_CLIENTS
        );

        // MAX+1: rifiutato a save (niente file creato) e a load.
        let over = cfg_at_max.paired_clients.clone();
        let mut over_plus_one = over;
        over_plus_one.push(PairedClient {
            name: "extra".into(),
            fingerprint: "b".repeat(64),
        });
        assert!(
            save_config_to(
                d.path(),
                &Config {
                    paired_clients: over_plus_one.clone(),
                    ..Config::default()
                }
            )
            .is_err()
        );

        // Load con MAX+1 client nel file: rifiutato.
        std::fs::write(
            d.path().join("config.json"),
            serde_json::to_vec(&Config {
                paired_clients: over_plus_one,
                ..Config::default()
            })
            .unwrap(),
        )
        .unwrap();
        assert!(load_config_from(d.path()).is_err());
    }

    /// `config.json` come FIFO: rifiutato a load (O_NONBLOCK impedisce il blocco,
    /// fstat rivela che non è un file regular). Niente lettura bloccante.
    #[cfg(unix)]
    #[test]
    fn fifo_config_rejected() {
        let d = tempfile::tempdir().unwrap();
        // mkfifo è unstable in Rust 1.94, usiamo libc direttamente.
        let path = d.path().join("config.json");
        let cstr = std::ffi::CString::new(path.as_os_str().as_bytes()).unwrap();
        let ret = unsafe { libc::mkfifo(cstr.as_ptr(), 0o600) };
        assert_eq!(
            ret,
            0,
            "mkfifo fallita: {}",
            std::io::Error::last_os_error()
        );
        // Il load deve fallire rapidamente (non bloccare su lettura FIFO).
        assert!(load_config_from(d.path()).is_err());
    }

    /// Cleanup del tmp quando il rename fallisce: nessun file residuo nella dir.
    /// Simuliamo un rename fallito plantando un config.json di tipo inappropriato
    /// (es. directory) che rende il renameat impossibile, e verifichiamo che il
    /// tmp sia rimosso.
    #[cfg(unix)]
    #[test]
    fn tmp_cleanup_on_rename_failure() {
        let d = tempfile::tempdir().unwrap();
        // Plantiamo una directory al posto di config.json: renameat fallisce con EISDIR.
        std::fs::create_dir(d.path().join("config.json")).unwrap();

        // Il save deve fallire (rename non può sovrascrivere una directory).
        let result = save_config_to(d.path(), &Config::default());
        assert!(result.is_err());

        // Verifica che nessun tmp residuo sia rimasto nella dir.
        let names: Vec<String> = std::fs::read_dir(&d)
            .unwrap()
            .map(|e| e.unwrap().file_name().into_string().unwrap())
            .collect();
        // Dovrebbe esserci solo la directory config.json plantata, nessun tmp.
        assert_eq!(names.len(), 1, "dir contiene {:?}", names);
        assert!(!names.iter().any(|n| n.contains("tmp")));
    }

    /// Path non-UTF-8: il load usa raw bytes via OsStrExt::as_bytes() e non
    /// panica; se il file non esiste (caso comune) ritorna default, se c'è un
    /// errore I/O viene propagato. Questo test verifica che la conversione
    /// path→CString non fallisca su byte non-UTF-8 validi.
    #[cfg(unix)]
    #[test]
    fn non_utf8_path_no_panic() {
        let _d = tempfile::tempdir().unwrap();
        // Usiamo un path con byte non-UTF-8 (0xFF è valido in OsStr, non in str).
        let bad_bytes: Vec<u8> = vec![
            0x2F, 0x74, 0x6D, 0x70, 0x2F, 0x74, 0x61, 0x73, 0x74, 0x69, 0x65, 0x72, 0x61, 0x2D,
            0x77, 0x69, 0x72, 0x65, 0x6C, 0x65, 0x73, 0x73, 0x2F, 0x6E, 0x6F, 0x6E, 0x2D, 0x75,
            0x74, 0x66, 0x38, 0xFF,
        ];
        // from_encoded_bytes_unchecked è unsafe: i byte devono essere una path OS valida.
        // 0xFF non è un byte NUL, quindi il path è valido per openat.
        let path = unsafe { std::ffi::OsString::from_encoded_bytes_unchecked(bad_bytes) };
        let p = Path::new(&path);

        // Il load non deve panicaere; ritorna Err (file non esiste) o Ok se il file c'è.
        // Qui verifichiamo solo che la conversione path→CString non fallisca.
        let _ = load_config_from(p); // non panica, è tutto qui il test
    }

    #[test]
    fn widget_position_roundtrip_in_tempdir() {
        let d = tempfile::tempdir().unwrap();
        let pos = WidgetPosition { x: 1234, y: -567 };
        save_widget_position_to(d.path(), pos).unwrap();
        assert_eq!(load_widget_position_from(d.path()), Some(pos));
    }

    #[test]
    fn widget_position_missing_file_is_none() {
        let d = tempfile::tempdir().unwrap();
        assert_eq!(load_widget_position_from(d.path()), None);
    }

    #[test]
    fn widget_position_invalid_json_is_none() {
        let d = tempfile::tempdir().unwrap();
        std::fs::write(d.path().join("widget-position.json"), b"{not json").unwrap();
        assert_eq!(load_widget_position_from(d.path()), None);
    }

    #[test]
    fn widget_position_out_of_range_rejected_on_save_and_load() {
        let d = tempfile::tempdir().unwrap();
        let bad = WidgetPosition { x: 100_001, y: 0 };
        assert!(save_widget_position_to(d.path(), bad).is_err());
        assert_eq!(std::fs::read_dir(d.path()).unwrap().count(), 0); // niente tmp
        std::fs::write(
            d.path().join("widget-position.json"),
            serde_json::to_vec(&bad).unwrap(),
        )
        .unwrap();
        assert_eq!(load_widget_position_from(d.path()), None);
    }

    #[test]
    fn widget_position_boundary_valid() {
        let d = tempfile::tempdir().unwrap();
        let pos = WidgetPosition {
            x: -100_000,
            y: 100_000,
        };
        assert!(pos.is_valid());
        save_widget_position_to(d.path(), pos).unwrap();
        assert_eq!(load_widget_position_from(d.path()), Some(pos));
    }

    #[cfg(unix)]
    #[test]
    fn widget_position_saved_files_are_private() {
        use std::os::unix::fs::PermissionsExt;
        let d = tempfile::tempdir().unwrap();
        save_widget_position_to(d.path(), WidgetPosition { x: 10, y: 20 }).unwrap();
        assert_eq!(
            std::fs::metadata(d.path()).unwrap().permissions().mode() & 0o777,
            0o700
        );
        let f = d.path().join("widget-position.json");
        assert_eq!(
            std::fs::metadata(&f).unwrap().permissions().mode() & 0o777,
            0o600
        );
        let names: Vec<_> = std::fs::read_dir(d.path())
            .unwrap()
            .map(|e| e.unwrap().file_name())
            .collect();
        assert_eq!(
            names,
            vec![std::ffi::OsString::from("widget-position.json")]
        );
    }

    #[cfg(unix)]
    #[test]
    fn widget_position_symlink_is_none() {
        use std::os::unix::fs::symlink;
        let d = tempfile::tempdir().unwrap();
        let outside = tempfile::tempdir().unwrap();
        let target = outside.path().join("widget-position.json");
        std::fs::write(&target, br#"{"x":1,"y":2}"#).unwrap();
        symlink(&target, d.path().join("widget-position.json")).unwrap();
        assert_eq!(load_widget_position_from(d.path()), None);
        assert!(target.is_file()); // nessuna scrittura fuori dalla dir
    }

    #[test]
    fn widget_position_save_error_is_err_not_panic() {
        let d = tempfile::tempdir().unwrap();
        let blocked = d.path().join("bloccata"); // file normale usato come directory
        std::fs::write(&blocked, b"x").unwrap();
        assert!(save_widget_position_to(&blocked, WidgetPosition { x: 1, y: 2 }).is_err());
    }

    #[test]
    fn language_roundtrip_in_tempdir() {
        let d = tempfile::tempdir().unwrap();
        save_language_to(d.path(), Language::It).unwrap();
        assert_eq!(load_language_from(d.path()), Language::It);
    }

    #[test]
    fn language_missing_file_is_en() {
        let d = tempfile::tempdir().unwrap();
        assert_eq!(load_language_from(d.path()), Language::En);
        assert_eq!(std::fs::read_dir(d.path()).unwrap().count(), 0);
    }

    #[test]
    fn language_invalid_json_is_en() {
        let d = tempfile::tempdir().unwrap();
        std::fs::write(d.path().join("language.json"), b"{not json").unwrap();
        assert_eq!(load_language_from(d.path()), Language::En);
    }

    #[cfg(unix)]
    #[test]
    fn language_symlink_is_en() {
        use std::os::unix::fs::symlink;
        let d = tempfile::tempdir().unwrap();
        let outside = tempfile::tempdir().unwrap();
        let target = outside.path().join("language.json");
        std::fs::write(&target, br#""it""#).unwrap();
        symlink(&target, d.path().join("language.json")).unwrap();
        assert_eq!(load_language_from(d.path()), Language::En);
        assert!(target.is_file());
    }

    #[cfg(unix)]
    #[test]
    fn language_saved_files_are_private() {
        use std::os::unix::fs::PermissionsExt;
        let d = tempfile::tempdir().unwrap();
        save_language_to(d.path(), Language::It).unwrap();
        assert_eq!(
            std::fs::metadata(d.path()).unwrap().permissions().mode() & 0o777,
            0o700
        );
        let f = d.path().join("language.json");
        assert_eq!(
            std::fs::metadata(&f).unwrap().permissions().mode() & 0o777,
            0o600
        );
        assert_eq!(std::fs::read_to_string(&f).unwrap().trim(), r#""it""#);
    }

    #[test]
    fn language_serialization_is_lowercase() {
        assert_eq!(serde_json::to_string(&Language::En).unwrap(), r#""en""#);
        assert_eq!(serde_json::to_string(&Language::It).unwrap(), r#""it""#);
        assert_eq!(Language::default(), Language::En);
    }

    #[test]
    fn compatibility_identifiers_unchanged() {
        assert_eq!(
            try_config_dir().unwrap().file_name().unwrap(),
            "tastiera-wireless"
        );
        assert_eq!(crate::crypto::SPAKE_ID, b"tastiera-wireless-pair-v1");
        assert_eq!(crate::crypto::CERT_NAME, "tastiera-wireless");
    }
}
