use crate::bytes::texto_limpo;

pub enum MensagemHttp {
    Requisicao {
        metodo: String,
        caminho: String,
        host: Option<String>,
        user_agent: Option<String>,
        /// Só o esquema (Basic, Bearer...). O valor nunca é guardado.
        autorizacao: Option<String>,
        /// Havia um campo de senha no formulário ou na URL. O valor nunca é guardado.
        senha_em_claro: bool,
        /// Tipo declarado do corpo e tamanho anunciado, para ler o corpo
        /// quando ele chega no segmento seguinte.
        tipo_corpo: Option<String>,
        tamanho_corpo: u64,
        /// O que deu para ver no corpo, se veio no mesmo segmento.
        corpo: Option<Corpo>,
    },
    Resposta {
        status: u16,
        tipo_conteudo: Option<String>,
        tamanho: Option<u64>,
        servidor: Option<String>,
        /// Cabeçalho Location dos redirecionamentos.
        local: Option<String>,
        /// Assinatura do arquivo no começo do corpo, se veio no mesmo segmento.
        assinatura: Option<&'static str>,
        /// O corpo não veio neste segmento.
        sem_corpo: bool,
    },
}

/// O que interessa no corpo de um pedido. Nenhum valor é guardado, exceto um
/// que tenha cara de nome de máquina.
#[derive(Default)]
pub struct Corpo {
    /// Declarado como formulário, mas com bytes que não são texto: dado
    /// cifrado ou compactado fingindo ser um formulário comum.
    pub binario_como_formulario: bool,
    /// Valor do formulário com formato de nome de computador Windows.
    pub nome_maquina: Option<String>,
}

const METODOS: [&str; 9] = ["GET", "POST", "PUT", "HEAD", "DELETE", "OPTIONS", "PATCH", "CONNECT", "TRACE"];

/// Teste barato, feito em todo segmento TCP, antes de tentar ler de verdade.
pub fn parece_http(c: &[u8]) -> bool {
    c.starts_with(b"HTTP/1.") || METODOS.iter().any(|m| c.len() > m.len() && c.starts_with(m.as_bytes()) && c[m.len()] == b' ')
}

pub fn ler(c: &[u8]) -> Option<MensagemHttp> {
    let cabecalho = &c[..c.len().min(16 * 1024)];
    let mut linhas = cabecalho.split(|&b| b == b'\n').map(|l| l.strip_suffix(b"\r").unwrap_or(l));
    let primeira = linhas.next()?;

    let mut campos: Vec<(String, &[u8])> = Vec::new();
    for linha in linhas {
        if linha.is_empty() || campos.len() >= 100 {
            break;
        }
        if let Some(p) = linha.iter().position(|&b| b == b':') {
            let nome = String::from_utf8_lossy(&linha[..p]).trim().to_ascii_lowercase();
            campos.push((nome, trim(&linha[p + 1..])));
        }
    }
    let campo = |nome: &str, maximo: usize| {
        campos.iter().find(|(n, _)| n == nome).map(|(_, v)| texto_limpo(v, maximo))
    };

    if let Some(resto) = primeira.strip_prefix(b"HTTP/1.") {
        let status = std::str::from_utf8(resto.get(2..5)?).ok()?.parse().ok()?;
        let corpo = corpo(c).filter(|b| !b.is_empty());
        // Corpo em pedaços ou compactado não começa com o arquivo.
        let codificado = campo("transfer-encoding", 64).is_some() || campo("content-encoding", 64).is_some();
        return Some(MensagemHttp::Resposta {
            status,
            tipo_conteudo: campo("content-type", 128),
            tamanho: campo("content-length", 20).and_then(|v| v.parse().ok()),
            servidor: campo("server", 128),
            local: campo("location", 512).filter(|v| !v.is_empty()),
            assinatura: if codificado { None } else { corpo.and_then(assinatura) },
            sem_corpo: corpo.is_none() && !codificado,
        });
    }

    let mut partes = primeira.splitn(3, |&b| b == b' ');
    let metodo = std::str::from_utf8(partes.next()?).ok()?;
    if !METODOS.contains(&metodo) {
        return None;
    }
    let caminho = texto_limpo(partes.next()?, 1024);
    if !partes.next()?.starts_with(b"HTTP/") {
        return None;
    }
    let tipo_corpo = campo("content-type", 128);
    let tamanho_corpo = campo("content-length", 20).and_then(|v| v.parse().ok()).unwrap_or(0);
    let corpo_aqui = corpo(c).filter(|b| !b.is_empty());
    Some(MensagemHttp::Requisicao {
        metodo: metodo.into(),
        caminho,
        host: campo("host", 255),
        user_agent: campo("user-agent", 512),
        autorizacao: campo("authorization", 64).and_then(|v| v.split_whitespace().next().map(str::to_owned)),
        senha_em_claro: tem_senha(primeira) || corpo_aqui.is_some_and(tem_senha),
        corpo: corpo_aqui.map(|b| ler_corpo(tipo_corpo.as_deref(), b)),
        tipo_corpo,
        tamanho_corpo,
    })
}

/// Formato do arquivo pelos primeiros bytes. Só os que importam para entrega
/// de malware: executáveis e arquivos compactados.
pub fn assinatura(b: &[u8]) -> Option<&'static str> {
    if b.starts_with(b"MZ") && b.len() >= 64 {
        Some("pe")
    } else if b.starts_with(b"\x7fELF") {
        Some("elf")
    } else if b.starts_with(b"PK\x03\x04") {
        Some("zip")
    } else if b.starts_with(b"Rar!\x1a\x07") {
        Some("rar")
    } else if b.starts_with(b"7z\xbc\xaf\x27\x1c") {
        Some("7z")
    } else {
        None
    }
}

/// Lê o corpo de um pedido. `tipo` é o Content-Type declarado.
pub fn ler_corpo(tipo: Option<&str>, b: &[u8]) -> Corpo {
    let b = &b[..b.len().min(4096)];
    let formulario = tipo.is_some_and(|t| t.to_ascii_lowercase().starts_with("application/x-www-form-urlencoded"));
    if !formulario {
        return Corpo::default();
    }
    // Formulário é texto: letras, números e %XX. Mais de um quarto de bytes
    // fora disso não é formulário.
    let estranhos = b.iter().filter(|c| !(c.is_ascii_graphic() || **c == b' ')).count();
    if b.len() >= 16 && estranhos * 4 > b.len() {
        return Corpo { binario_como_formulario: true, nome_maquina: None };
    }
    let texto = String::from_utf8_lossy(b);
    let nome_maquina = texto.split('&').find_map(|par| {
        let (chave, valor) = par.split_once('=')?;
        let valor = valor.replace("%2D", "-").replace("%2d", "-");
        nome_de_maquina(chave, &valor).then_some(valor)
    });
    Corpo { binario_como_formulario: false, nome_maquina }
}

/// Chaves que costumam carregar o nome da máquina no contato de um malware.
const CHAVES_DE_MAQUINA: &[&str] =
    &["computername", "computer", "hostname", "host_name", "machine", "machinename", "pcname", "pc", "maquina", "cli"];

/// Nome NetBIOS (até 15 caracteres, letras, números e hífen) no formato que o
/// Windows dá por padrão, como DESKTOP-ABC123, WIN-ABC123 ou FULANO-PC. Com uma
/// chave que diz "nome da máquina", basta o formato NetBIOS em maiúsculas.
fn nome_de_maquina(chave: &str, valor: &str) -> bool {
    let netbios = (3..=15).contains(&valor.len())
        && valor.bytes().all(|c| c.is_ascii_alphanumeric() || c == b'-' || c == b'_')
        && valor.bytes().any(|c| c.is_ascii_alphabetic());
    if !netbios {
        return false;
    }
    let m = valor.to_ascii_uppercase();
    let padrao = m.ends_with("-PC") || m.starts_with("DESKTOP-") || m.starts_with("WIN-") || m.starts_with("LAPTOP-");
    let chave = chave.to_ascii_lowercase();
    padrao || (CHAVES_DE_MAQUINA.contains(&chave.as_str()) && !valor.bytes().any(|c| c.is_ascii_lowercase()) && valor.contains('-'))
}

const CAMPOS_DE_SENHA: [&[u8]; 6] = [b"pass=", b"password=", b"passwd=", b"pwd=", b"senha=", b"\"password\":"];

fn tem_senha(b: &[u8]) -> bool {
    let b = b.to_ascii_lowercase();
    CAMPOS_DE_SENHA.iter().any(|c| b.windows(c.len()).any(|j| j == *c))
}

/// O que veio depois dos cabeçalhos no mesmo segmento.
fn corpo(c: &[u8]) -> Option<&[u8]> {
    let p = c.windows(4).position(|j| j == b"\r\n\r\n")?;
    Some(&c[p + 4..c.len().min(p + 4 + 4096)])
}

fn trim(b: &[u8]) -> &[u8] {
    let inicio = b.iter().position(|c| !c.is_ascii_whitespace()).unwrap_or(b.len());
    let fim = b.iter().rposition(|c| !c.is_ascii_whitespace()).map_or(inicio, |p| p + 1);
    &b[inicio..fim]
}

#[cfg(test)]
mod testes {
    use super::*;

    #[test]
    fn requisicao_sem_guardar_senha() {
        let c = b"GET /admin HTTP/1.1\r\nHost: intranet.local\r\nAuthorization: Basic YWRtaW46c2VuaGE=\r\n\r\n";
        assert!(parece_http(c));
        let Some(MensagemHttp::Requisicao { host, autorizacao, caminho, .. }) = ler(c) else { panic!() };
        assert_eq!(host.as_deref(), Some("intranet.local"));
        assert_eq!(caminho, "/admin");
        assert_eq!(autorizacao.as_deref(), Some("Basic"));
    }

    #[test]
    fn senha_no_formulario() {
        let c = b"POST /login HTTP/1.1\r\nHost: a\r\nContent-Length: 30\r\n\r\nuser=analyst&pass=invalid-demo";
        let Some(MensagemHttp::Requisicao { senha_em_claro, .. }) = ler(c) else { panic!() };
        assert!(senha_em_claro);
        let c = b"GET /busca?q=password HTTP/1.1\r\nHost: a\r\n\r\n";
        let Some(MensagemHttp::Requisicao { senha_em_claro, .. }) = ler(c) else { panic!() };
        assert!(!senha_em_claro);
    }

    #[test]
    fn nome_da_maquina_no_formulario() {
        let c = ler_corpo(Some("application/x-www-form-urlencoded"), b"tipo=cli&cli=VENTURA-PC");
        assert_eq!(c.nome_maquina.as_deref(), Some("VENTURA-PC"));
        assert!(!c.binario_como_formulario);
        let c = ler_corpo(Some("application/x-www-form-urlencoded"), b"q=busca&lang=pt-BR&page=2");
        assert!(c.nome_maquina.is_none());
        // Nome no formato padrão, mas o corpo não é formulário.
        assert!(ler_corpo(Some("application/json"), b"VENTURA-PC").nome_maquina.is_none());
    }

    #[test]
    fn formulario_que_nao_e_texto() {
        let binario: Vec<u8> = (0u8..128).map(|i| i.wrapping_mul(37) ^ 0xa5).collect();
        assert!(ler_corpo(Some("application/x-www-form-urlencoded"), &binario).binario_como_formulario);
        assert!(!ler_corpo(Some("application/octet-stream"), &binario).binario_como_formulario);
    }

    #[test]
    fn redirecionamento_e_assinatura() {
        let c = b"HTTP/1.1 302 Found\r\nlocation: https://example.test/a/Boleto.zip?d=1\r\nContent-Length: 0\r\n\r\n";
        let Some(MensagemHttp::Resposta { local, .. }) = ler(c) else { panic!() };
        assert_eq!(local.as_deref(), Some("https://example.test/a/Boleto.zip?d=1"));
        let mut c = b"HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\n\r\nMZ".to_vec();
        c.extend([0u8; 62]);
        let Some(MensagemHttp::Resposta { assinatura, .. }) = ler(&c) else { panic!() };
        assert_eq!(assinatura, Some("pe"));
    }

    #[test]
    fn resposta() {
        let c = b"HTTP/1.1 200 OK\r\nContent-Type: application/x-msdownload\r\nContent-Length: 2048\r\n\r\nMZ";
        let Some(MensagemHttp::Resposta { status, tamanho, .. }) = ler(c) else { panic!() };
        assert_eq!((status, tamanho), (200, Some(2048)));
    }
}
