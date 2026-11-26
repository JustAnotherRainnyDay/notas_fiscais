import atexit
import csv
import os
import sys
import tempfile
import time
import tomllib
import xml.etree.ElementTree as ET
from datetime import datetime

import requests
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.serialization import pkcs12

# --------------------------------------------------------------------------------------
# Carregando dados do arquivo de configurações
# --------------------------------------------------------------------------------------
with open("config.toml", "rb") as c:
    config = tomllib.load(c)

NS_NFE = config["links"]["NS_NFE"]
NS_SOAP = config["links"]["NS_SOAP"]

TP_AMB = config["tp_amb"]
ENDPOINTS = config["endpoints"]

COD_UF = config["cod_uf"]
UF_COD = {v: k for k, v in COD_UF.items()}

CSTAT_CONSULTA = config["status_consulta"]


# --------------------------------------------------------------------------------------
# Certificado
# --------------------------------------------------------------------------------------
def gerar_pem(caminho_pfx: str, senha: str):
    """Converte o .pfx em arquivos PEM temporários

    Args:
        caminho_pfx (str): Caminho do .pfx
        senha (str): Senha do .pfx
    """
    with open(caminho_pfx, "rb") as f:
        chave, cert, _ = pkcs12.load_key_and_certificates(f.read(), senha.encode())
    if chave is None or cert is None:
        raise ValueError("PFX sem chave privada ou certificado")

    tmpdir = tempfile.mkdtemp()
    cert_path = os.path.join(tmpdir, "cert.pem")
    key_path = os.path.join(tmpdir, "key.pem")
    with open(cert_path, "wb") as f:
        f.write(cert.public_bytes(serialization.Encoding.PEM))
    with open(key_path, "wb") as f:
        f.write(
            chave.private_bytes(
                serialization.Encoding.PEM,
                serialization.PrivateFormat.TraditionalOpenSSL,
                serialization.NoEncryption(),
            )
        )
    os.chmod(key_path, 0o600)

    def limpar():
        for p in (cert_path, key_path):
            try:
                os.remove(p)
            except OSError:
                pass
        try:
            os.rmdir(tmpdir)
        except OSError:
            pass

    atexit.register(limpar)
    return cert_path, key_path


# --------------------------------------------------------------------------------------
# Validação da chave de acesso
# --------------------------------------------------------------------------------------
def dv_chave(base43: str) -> int:
    """Faz o cálculo do dígito verificador com base nos 43 primeiros digitos

    Args:
        base43 (str): 43 primeiros dígitos da chave de acesso

    Returns:
        int: Dígito verificador
    """
    pesos = [2, 3, 4, 5, 6, 7, 8, 9]
    soma = sum(int(d) * pesos[i % 8] for i, d in enumerate(reversed(base43)))
    resto = soma % 11
    return 0 if resto in {0, 1} else 11 - resto


def validar_chave(chave: str):
    """Verifica se a chave de acesso é válida

    Args:
        chave (str): Chave de acesso
    """
    chave = "".join(c for c in chave if c.isdigit())
    if len(chave) != 44:
        return None, "A chave deve ter 44 dígitos"
    if chave[:2] not in COD_UF:
        return None, f"Código de UF inválido ({chave[:2]})"
    if dv_chave(chave[:43]) != int(chave[43]):
        return None, "Dígito verificador inválido"
    return chave, None


# --------------------------------------------------------------------------------------
# SOAP
# --------------------------------------------------------------------------------------
def envelope(wsdl_ns: str, corpo: str) -> str:
    return (
        '<?xml version="1.0" encoding="utf-8"?>'
        f'<soap12:Envelope xmlns:soap12="{NS_SOAP}"><soap12:Body>'
        f'<nfeDadosMsg xmlns="{wsdl_ns}">{corpo}</nfeDadosMsg>'
        "</soap12:Body></soap12:Envelope>"
    )


def chamar(url, xml, cert, verify, timeout=30):
    headers = {"Content-Type": "application/soap+xml; charset=utf-8"}
    r = requests.post(url, data=xml.encode("utf-8"), headers=headers,
                      cert=cert, verify=verify, timeout=timeout)
    r.raise_for_status()
    return ET.fromstring(r.content)


def achar(raiz, tag):
    el = raiz.find(f".//{{{NS_NFE}}}{tag}")
    return el.text if el is not None else None


# --------------------------------------------------------------------------------------
# Serviços
# --------------------------------------------------------------------------------------
def status_sevico(url, uf_cod, ambiente, cert, verify):
    corpo = (
        f'<consStatServ xmlns="{NS_NFE}" versao="4.00">'
        f"<tpAmb>{ambiente}</tpAmb><cUF>{uf_cod}</cUF><xServ>STATUS</xServ>"
        "</consStatServ>"
    )
    xml = envelope(f"{NS_NFE}/wsdl/NFeStatusServico4", corpo)
    raiz = chamar(url, xml, cert, verify)
    return achar(raiz, "cStat"), achar(raiz, "xMotivo")


def consultar_chave(url, chave, ambiente, cert, verify):
    corpo = (
        f'<consSitNFe xmlns="{NS_NFE}" versao="4.00">'
        f"<tpAmb>{ambiente}</tpAmb><xServ>CONSULTAR</xServ><chNFe>{chave}</chNFe>"
        "</consSitNFe>"
    )
    xml = envelope(f'{NS_NFE}/wsdl/NFeConsultaProtocolo4', corpo)
    raiz = chamar(url, xml, cert, verify)
    return {
        "cStat": achar(raiz, "cStat"),
        "xMotivo": achar(raiz, "xMotivo"),
        "nProt": achar(raiz, "nProt"),
        "dhRecbto": achar(raiz, "dhRecbto"),
    }


# --------------------------------------------------------------------------------------
# Main
# --------------------------------------------------------------------------------------
def main(
        pfx,
        senha,
        ca_bundle=r"C:\Users\Usuário\Documents\Projetos\notas_fiscais\ca-bundles\cadeia_icp.pem",
        saida="chaves_consultadas.csv",
        chave_unica=None,
        arquivo=None,
        intervalo=1.0,
        autorizador="SP",  # retirar daqui vai ter que ser variavel dentro da função
        uf="SP",  # retirar daqui vai ter que ser variavel dentro da função
        ambiente="producao",
    ):
    chaves = [chave_unica] if chave_unica else []
    print(chaves)
    if arquivo is not None:
        with open(arquivo) as f:
            chaves += [l.strip() for l in f if l.strip()]
    if not chaves:
        sys.exit("Informe uma chave de acesso.")

    if uf.upper() not in UF_COD:
        sys.exit(f"UF invalida: {uf}")

    cert = gerar_pem(pfx, senha)
    tp_amb = TP_AMB[ambiente]
    url_status, url_consulta = ENDPOINTS[autorizador][ambiente]

    # Verificação do status do webservice
    print(f"Verificando status do serviço ({url_status})")
    try:
        cstat, motivo = status_sevico(
            url_status, UF_COD[uf.upper()], tp_amb, cert, ca_bundle
        )
    except requests.RequestException as e:
        sys.exit(f"Falha na comunicação com o o serviço: {e}")

    print(f"{cstat} - {motivo}")
    if cstat != "107":
        sys.exit("Serviço não está operacional. Consulta cancelada")

    # Consulta das chaves
    print("Serviço OK. Consultando chaves...\n")
    linhas = []

    def registrar(chave, cstat="", situacao="", motivo="", nprot="", dhrecbto="", obs=""):
        linhas.append({
            "chave": chave,
            "cStat": cstat,
            "situacao": situacao,
            "xMotivo": motivo,
            "nProt": nprot,
            "dhRecbto": dhrecbto,
            "observacao": obs,
            "consultado_em": datetime.now().isoformat(timespec="seconds"),
        })
    for bruta in chaves:
        chave, erro = validar_chave(bruta)
        if erro:
            print(f"{bruta}: ignorada ({erro})")
            registrar(bruta, obs=f"Ignorada: {erro}")
            continue
        try:
            r = consultar_chave(url_consulta, chave, tp_amb, cert, ca_bundle)
        except requests.RequestException as e:
            print(f"{chave}: erro de comunicação ({e})")
            registrar(chave, obs=f"Erro de comunicação: {e}")
            continue

        desc = CSTAT_CONSULTA.get(r["cStat"], r["xMotivo"])
        linha = f"{chave}: cStat={r['cStat']} - {desc}"
        if r["nProt"]:
            linha += f" |protocolo={r["nProt"]} | {r["dhRecbto"]}"
        print(linha)
        registrar(chave, r["cStat"], desc, r["xMotivo"], r["nProt"], r['dhRecbto'])

        if r["cStat"] == "656":
            print("Bloqueio por consumo indevido; interrompendo.")
            registrar(
                "",
                obs="Consulta interrompida por cStat 656; chaves seguintes não consultadas"
            )
            break
        time.sleep(intervalo)

    # Geração do CSV
    campos = ["chave", "cStat", "situacao", "xMotivo", "nProt",
              "dhRecbto", "observacao", "consultado_em"]
    with open(saida, "w", newline="", encoding="utf-8-sig") as f:
        w = csv.DictWriter(f, fieldnames=campos, delimiter=";")
        w.writeheader()
        w.writerows(linhas)
    print(f"\nCSV gerado: {saida} ({len(linhas)} linhas)")


if __name__ == "__main__":
    main(
        r"C:\Users\Usuário\Documents\Projetos\consulta_nacional_API\certificates\valids\DROP - Drop2026.pfx",
        "Drop2026",
        chave_unica="35260854374525000116550010007521571788894764",
        arquivo=r'C:\Users\Usuário\Documents\Projetos\notas_fiscais\chaves.txt'
    )