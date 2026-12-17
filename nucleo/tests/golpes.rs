//! Padrões de dois laboratórios reais (um trojan bancário que chega pelo
//! golpe do boleto e um bot de spam), recriados com pacotes sintéticos mínimos.
//! Nenhum byte das capturas originais está aqui: os corpos são inventados e o
//! "executável" é só o cabeçalho MZ seguido de zeros.

use panthera_wire_nucleo::{Analise, Relatorio};

const VITIMA: [u8; 4] = [10, 0, 0, 5];
const RESOLVEDOR: [u8; 4] = [10, 0, 0, 1];
const INICIO_US: u64 = 1_700_000_000_000_000;

const SYN: u8 = 0x02;
const ACK: u8 = 0x10;
const PSH_ACK: u8 = 0x18;
const FIN_ACK: u8 = 0x11;
const RST_ACK: u8 = 0x14;

/// Escreve um pcap (Ethernet, IPv4) pacote a pacote.
struct Pcap {
    b: Vec<u8>,
    porta: u16,
}

impl Pcap {
    fn new() -> Self {
        let mut b = Vec::new();
        b.extend(0xa1b2_c3d4u32.to_le_bytes());
        b.extend(2u16.to_le_bytes());
        b.extend(4u16.to_le_bytes());
        b.extend([0u8; 8]);
        b.extend(65535u32.to_le_bytes());
        b.extend(1u32.to_le_bytes());
        Self { b, porta: 49_000 }
    }

    fn quadro(&mut self, ts: u64, origem: [u8; 4], destino: [u8; 4], protocolo: u8, camada4: &[u8]) {
        let mut q = vec![0x02, 0, 0, 0, 0, 0x02, 0x02, 0, 0, 0, 0, 0x01, 0x08, 0x00];
        let total = (20 + camada4.len()) as u16;
        q.extend([0x45, 0]);
        q.extend(total.to_be_bytes());
        q.extend([0, 0, 0x40, 0, 64, protocolo, 0, 0]);
        q.extend(origem);
        q.extend(destino);
        q.extend(camada4);
        let ts_us = INICIO_US + ts;
        self.b.extend(((ts_us / 1_000_000) as u32).to_le_bytes());
        self.b.extend(((ts_us % 1_000_000) as u32).to_le_bytes());
        self.b.extend((q.len() as u32).to_le_bytes());
        self.b.extend((q.len() as u32).to_le_bytes());
        self.b.extend(q);
    }

    #[allow(clippy::too_many_arguments)]
    fn tcp(&mut self, ts: u64, origem: [u8; 4], po: u16, destino: [u8; 4], pd: u16, flags: u8, seq: u32, carga: &[u8]) {
        let mut t = Vec::new();
        t.extend(po.to_be_bytes());
        t.extend(pd.to_be_bytes());
        t.extend(seq.to_be_bytes());
        t.extend(1u32.to_be_bytes());
        t.extend([0x50, flags, 0xff, 0xff, 0, 0, 0, 0]);
        t.extend(carga);
        self.quadro(ts, origem, destino, 6, &t);
    }

    /// Conexão completa: handshake, cada segmento na sua direção, FIN.
    /// `true` é do cliente para o servidor.
    fn conversa(&mut self, ts: u64, servidor: [u8; 4], porta: u16, segmentos: &[(bool, &[u8])]) {
        self.porta += 1;
        let pc = self.porta;
        let (mut sc, mut ss) = (1000u32, 5000u32);
        self.tcp(ts, VITIMA, pc, servidor, porta, SYN, sc - 1, b"");
        self.tcp(ts + 1, servidor, porta, VITIMA, pc, SYN | ACK, ss - 1, b"");
        self.tcp(ts + 2, VITIMA, pc, servidor, porta, ACK, sc, b"");
        for (i, (ida, carga)) in segmentos.iter().enumerate() {
            let t = ts + 10 + i as u64 * 10;
            if *ida {
                self.tcp(t, VITIMA, pc, servidor, porta, PSH_ACK, sc, carga);
                sc += carga.len() as u32;
            } else {
                self.tcp(t, servidor, porta, VITIMA, pc, PSH_ACK, ss, carga);
                ss += carga.len() as u32;
            }
        }
        let t = ts + 10 + segmentos.len() as u64 * 10;
        self.tcp(t, VITIMA, pc, servidor, porta, FIN_ACK, sc, b"");
        self.tcp(t + 1, servidor, porta, VITIMA, pc, FIN_ACK, ss, b"");
    }

    /// Tentativa de conexão: sem resposta ou recusada.
    fn tentativa(&mut self, ts: u64, servidor: [u8; 4], porta: u16, recusada: bool) {
        self.porta += 1;
        let pc = self.porta;
        self.tcp(ts, VITIMA, pc, servidor, porta, SYN, 0, b"");
        if recusada {
            self.tcp(ts + 1, servidor, porta, VITIMA, pc, RST_ACK, 0, b"");
        }
    }

    /// Resposta DNS com um registro A: é assim que o nome fica ligado ao IP.
    fn dns(&mut self, ts: u64, nome: &str, ip: [u8; 4]) {
        let mut m = vec![0x12, 0x34, 0x81, 0x80, 0, 1, 0, 1, 0, 0, 0, 0];
        for rotulo in nome.split('.') {
            m.push(rotulo.len() as u8);
            m.extend(rotulo.as_bytes());
        }
        m.extend([0, 0, 1, 0, 1, 0xc0, 0x0c, 0, 1, 0, 1, 0, 0, 0x0e, 0x10, 0, 4]);
        m.extend(ip);
        let mut u = Vec::new();
        u.extend(53u16.to_be_bytes());
        u.extend(53_000u16.to_be_bytes());
        u.extend(((8 + m.len()) as u16).to_be_bytes());
        u.extend([0, 0]);
        u.extend(m);
        self.quadro(ts, RESOLVEDOR, VITIMA, 17, &u);
    }

    fn analisar(self) -> Relatorio {
        let mut a = Analise::new();
        a.alimentar(&self.b).unwrap();
        a.finalizar()
    }
}

fn get(host: &str, caminho: &str, ua: &str) -> Vec<u8> {
    format!("GET {caminho} HTTP/1.1\r\nUser-Agent: {ua}\r\nHost: {host}\r\nConnection: Keep-Alive\r\n\r\n").into_bytes()
}

fn post(host: &str, caminho: &str, ua: &str, tipo: &str, corpo: &[u8], junto: bool) -> Vec<u8> {
    let mut p = format!(
        "POST {caminho} HTTP/1.1\r\nContent-Type: {tipo}\r\nContent-Length: {}\r\nUser-Agent: {ua}\r\nHost: {host}\r\n\r\n",
        corpo.len()
    )
    .into_bytes();
    if junto {
        p.extend(corpo);
    }
    p
}

fn alerta<'a>(r: &'a Relatorio, regra: &str) -> &'a panthera_wire_nucleo::relatorio::Alerta {
    let regras: Vec<&str> = r.alertas.iter().map(|a| a.regra).collect();
    r.alertas.iter().find(|a| a.regra == regra).unwrap_or_else(|| panic!("sem {regra} em {regras:?}"))
}

const NAVEGADOR: &str = "Mozilla/5.0 (Windows NT 6.1; Trident/7.0; rv:11.0) like Gecko";
const INDY: &str = "Mozilla/3.0 (compatible; Indy Library)";

/// Golpe do boleto: link encurtado, redirecionamento para um .zip num serviço
/// de hospedagem (por HTTPS, só o Location aparece) e, depois de aberto, o
/// trojan avisa o servidor com o nome da máquina no corpo do POST.
#[test]
fn golpe_do_boleto() {
    const ENCURTADOR: [u8; 4] = [198, 51, 100, 11];
    const GOLPE: [u8; 4] = [203, 0, 113, 213];
    let mut p = Pcap::new();
    p.dns(0, "bit.ly", ENCURTADOR);
    p.conversa(1_000, ENCURTADOR, 80, &[
        (true, &get("bit.ly", "/2xYzAbc", NAVEGADOR)),
        (false, b"HTTP/1.1 301 Moved Permanently\r\nLocation: http://via2.boleto-exemplo.test/via/\r\nContent-Length: 0\r\n\r\n"),
    ]);
    p.dns(500_000, "via2.boleto-exemplo.test", GOLPE);
    p.conversa(1_000_000, GOLPE, 80, &[
        (true, &get("via2.boleto-exemplo.test", "/via/", NAVEGADOR)),
        (false, b"HTTP/1.1 302 Found\r\nlocation: https://sites.example.test/site/segundavia/Imprimir_Via2.zip?d=1\r\nContent-Length: 0\r\n\r\n"),
    ]);
    // Cabeçalho e corpo do POST em segmentos separados, como a biblioteca faz.
    let corpo = b"tipo=cli&cli=VENTURA-PC";
    p.conversa(60_000_000, GOLPE, 80, &[
        (true, &post("www.contato-exemplo.test", "/a.php", INDY, "application/x-www-form-urlencoded", corpo, false)),
        (true, corpo),
        (false, b"HTTP/1.0 200 OK\r\nContent-Type: text/html\r\nContent-Length: 0\r\n\r\n"),
    ]);
    let r = p.analisar();

    let red = alerta(&r, "redirecionamento_suspeito");
    assert_eq!(red.severidade, "alta");
    assert_eq!(red.parametros["cadeia"], "bit.ly → via2.boleto-exemplo.test → sites.example.test");
    assert_eq!(red.parametros["arquivo"], "Imprimir_Via2.zip");
    assert_eq!(red.parametros["encurtador"], "true");
    assert_eq!(red.alvo.as_deref(), Some("via2.boleto-exemplo.test"));
    assert_eq!(red.tecnica, Some("T1204.001"));

    let checkin = alerta(&r, "checkin_c2");
    assert_eq!((checkin.severidade, checkin.parametros["nome_maquina"].as_str()), ("alta", "VENTURA-PC"));
    assert_eq!(checkin.parametros["caminho"], "/a.php");

    let ua = r.alertas.iter().find(|a| a.regra == "user_agent_suspeito" && a.parametros["marca"] == "indy library");
    assert_eq!(ua.map(|a| a.severidade), Some("media"), "{:?}", r.alertas.iter().map(|a| &a.parametros).collect::<Vec<_>>());

    // O redirecionamento e o contato saem do mesmo servidor: uma história só.
    let h = &r.historia;
    assert_eq!(h.paciente_zero.map(|ip| ip.to_string()).as_deref(), Some("10.0.0.5"));
    let c = &h.cadeias[0];
    assert_eq!((c.confianca, c.motivo), ("alta", "entrega_e_controle"));
    assert_eq!(c.passos.first().map(|p| p.fase), Some("entrega"));
}

/// Um redirecionamento comum, de página para página, não é golpe.
#[test]
fn redirecionamento_para_pagina_nao_alerta() {
    let mut p = Pcap::new();
    p.conversa(0, [198, 51, 100, 20], 80, &[
        (true, &get("loja.example.test", "/promo", NAVEGADOR)),
        (false, b"HTTP/1.1 302 Found\r\nLocation: https://loja.example.test/promo/index.html\r\nContent-Length: 0\r\n\r\n"),
    ]);
    let r = p.analisar();
    assert!(r.alertas.iter().all(|a| a.regra != "redirecionamento_suspeito"));
}

/// Bot de spam: baixa um executável com extensão falsa, fala com o servidor de
/// comando por POST com corpo cifrado, espalha POST / por dezenas de sites e
/// manda e-mail direto para muitos servidores.
#[test]
fn bot_de_spam() {
    const ENTREGA: [u8; 4] = [203, 0, 113, 207];
    let mut p = Pcap::new();
    p.dns(0, "entrega.example.test", ENTREGA);
    // Cabeçalho da resposta num segmento, o executável no seguinte.
    let mut mz = b"MZ\x90\x00\x03\x00\x00\x00\x04\x00\x00\x00\xff\xff\x00\x00".to_vec();
    mz.resize(256, 0);
    p.conversa(1_000, ENTREGA, 80, &[
        (true, &get("entrega.example.test", "/gerv.gun", "Mozilla/4.0 (compatible; Win32; WinHttp.WinHttpRequest.5)")),
        (false, b"HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\nContent-Length: 256\r\n\r\n"),
        (false, &mz),
    ]);
    let cifrado: Vec<u8> = (0u8..128).map(|i| i.wrapping_mul(73) ^ 0x5c).collect();
    p.conversa(300_000_000, ENTREGA, 80, &[
        (true, &post("painel.example.test", "/auth/ajax/123456/?min=data", NAVEGADOR, "application/x-www-form-urlencoded", &cifrado, true)),
        (false, b"HTTP/1.1 302 Moved Temporarily\r\nLocation: /auth/index.php\r\nContent-Length: 0\r\n\r\n"),
    ]);

    // POST / para 16 sites legítimos (resolvidos por DNS), quase sempre com erro,
    // e mais 12 que nem responderam: não é varredura, é a mesma rotação.
    let msie = "Mozilla/4.0 (compatible; MSIE 6.0; Windows NT 5.1; SV1)";
    for i in 0..28u8 {
        let ip = [198, 51, 100, 100 + i];
        let nome = format!("www.site{i}.example.test");
        let t = 400_000_000 + u64::from(i) * 1_000_000;
        p.dns(t, &nome, ip);
        if i < 16 {
            let resposta: &[u8] = if i < 4 { b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n" } else { b"HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\n\r\n" };
            p.conversa(t + 100, ip, 80, &[(true, &post(&nome, "/", msie, "application/octet-stream", b"bVc4aXFDVExHYUplRE4xM3Y1d3k=", true)), (false, resposta)]);
        } else {
            p.tentativa(t + 100, ip, 80, i % 2 == 0);
        }
    }

    // SMTP para 14 servidores: metade aceita, metade não.
    for i in 0..14u8 {
        let ip = [203, 0, 113, 10 + i];
        let t = 500_000_000 + u64::from(i) * 500_000;
        p.dns(t, &format!("mx{i}.example.test"), ip);
        if i % 2 == 0 {
            p.conversa(t + 100, ip, 25, &[(false, b"220 mx.example.test ESMTP\r\n"), (true, b"EHLO bot\r\n")]);
        } else {
            p.tentativa(t + 100, ip, 25, i % 4 == 1);
        }
    }
    let r = p.analisar();

    let dl = r.alertas.iter().find(|a| a.regra == "download_executavel" && a.parametros["url"] == "entrega.example.test/gerv.gun");
    let dl = dl.expect("o .gun que começa com MZ não virou download de executável");
    assert_eq!((dl.severidade, dl.parametros["extensao_falsa"].as_str(), dl.parametros["assinatura"].as_str()), ("alta", "true", "pe"));

    let disfarce = alerta(&r, "post_disfarcado");
    assert_eq!((disfarce.severidade, disfarce.alvo.as_deref()), ("alta", Some("painel.example.test")));

    let rot = alerta(&r, "c2_rotativo");
    assert_eq!((rot.parametros["dominios"].as_str(), rot.parametros["forma"].as_str()), ("16", "POST /?"));

    let spam = alerta(&r, "envio_spam");
    assert_eq!((spam.severidade, spam.fase), ("alta", "impacto"));
    assert_eq!((spam.parametros["servidores"].as_str(), spam.parametros["aceitos"].as_str()), ("14", "7"));

    // Nem o e-mail nem os sites que não responderam são varredura.
    let varreduras: Vec<_> = r.alertas.iter().filter(|a| a.regra == "varredura_hosts").map(|a| &a.parametros).collect();
    assert!(varreduras.is_empty(), "{varreduras:?}");

    // Download e comando no mesmo servidor, depois o envio de spam.
    let c = &r.historia.cadeias[0];
    assert_eq!((c.confianca, c.motivo), ("alta", "entrega_e_controle"));
    assert!(c.fases.contains(&"impacto"), "{:?}", c.fases);
}

/// Varredura de verdade (endereços sem nome nenhum) continua sendo varredura.
#[test]
fn varredura_de_enderecos_continua() {
    let mut p = Pcap::new();
    for i in 0..12u8 {
        p.tentativa(u64::from(i) * 1000, [198, 51, 100, 30 + i], 445, i % 2 == 0);
    }
    let r = p.analisar();
    let v = alerta(&r, "varredura_hosts");
    assert_eq!((v.parametros["porta"].as_str(), v.parametros["quantidade"].as_str()), ("445", "12"));
}
