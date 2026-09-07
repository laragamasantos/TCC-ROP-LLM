import json
import os
import re
import struct
import time

from dataclasses import dataclass, field
from enum import Enum
from pathlib import Path
from typing import Dict, List, Optional, Tuple, Any, Set

import keystone
from groq import Groq, RateLimitError
from unicorn import (
    UC_ARCH_X86,
    UC_MODE_32,
    UC_PROT_ALL,
    UC_PROT_READ,
    UC_PROT_EXEC,
    Uc,
    UcError,
    UC_HOOK_CODE,
    UC_HOOK_MEM_READ,
    UC_HOOK_MEM_WRITE,
    UC_HOOK_MEM_FETCH_UNMAPPED,
    UC_HOOK_MEM_READ_UNMAPPED,
    UC_HOOK_MEM_WRITE_UNMAPPED,
    UC_MEM_READ,
    UC_MEM_WRITE,
    UC_MEM_FETCH_UNMAPPED,
    UC_MEM_READ_UNMAPPED,
    UC_MEM_WRITE_UNMAPPED,
)
from unicorn.x86_const import (
    UC_X86_REG_EAX,
    UC_X86_REG_EBP,
    UC_X86_REG_EBX,
    UC_X86_REG_ECX,
    UC_X86_REG_EDI,
    UC_X86_REG_EDX,
    UC_X86_REG_EIP,
    UC_X86_REG_ESI,
    UC_X86_REG_ESP,
)


# ==============================================================================
# CONFIGURAÇÃO
# ==============================================================================

MODELO_FASE1 = "openai/gpt-oss-120b"
MODELO_FASE2 = "qwen/qwen3.8-27b"

CAMINHO_TODOS_BLOCOS = Path(r"teste_candidatos_llm.jsonl")
CAMINHO_CADEIA_ALVO = Path(r"teste_cadeia_alvo.txt")
CAMINHO_AMBIENTE = Path(r"teste_ambiente_emulacao.json")

ARQUIVO_SAIDA = "resultado_layout_completo.txt"

ESPERA_INICIAL = 10
ESPERA_MAXIMA = 60
TENTATIVAS_MAXIMAS = 5
TEMPO_PROTECAO_COTA = 3
MAX_REFLEXION_LOOPS = 2

STACK_BASE = 0x10000000
STACK_SIZE = 0x00100000

PAGE_SIZE = 0x1000
MAX_INSTRUCOES_EMULACAO = 500

SENTINEL_ADDRESS = 0xEEEE0000


# ==============================================================================
# REGISTRADORES E ESTRUTURAS BÁSICAS
# ==============================================================================

REGISTRADORES_X86 = {
    "EAX": UC_X86_REG_EAX,
    "EBX": UC_X86_REG_EBX,
    "ECX": UC_X86_REG_ECX,
    "EDX": UC_X86_REG_EDX,
    "ESI": UC_X86_REG_ESI,
    "EDI": UC_X86_REG_EDI,
    "EBP": UC_X86_REG_EBP,
}


@dataclass(frozen=True)
class GadgetInfo:
    gadget_id: str
    address: str
    asm: str


# ==============================================================================
# TELEMETRIA
# ==============================================================================

class TerminationReason(Enum):
    SUCCESS_SENTINEL = "Término lógico alcançado (Sentinela)"
    POSTCONDITION_SATISFIED = "Postconditions finais satisfeitas"
    TIMEOUT_INSTRUCTIONS = "Limite de instruções excedido (Timeout/Loop)"
    MEM_UNMAPPED_READ = "Leitura em memória não mapeada"
    MEM_UNMAPPED_WRITE = "Escrita em memória não mapeada"
    MEM_UNMAPPED_FETCH = "Execução em endereço inválido"
    EMULATION_ERROR = "Erro interno ou exceção nativa"


@dataclass
class MemAccess:
    is_write: bool
    address: int
    size: int
    value: int
    is_stack: bool


@dataclass
class InstructionTrace:
    step_index: int
    eip: int
    esp_before: int
    esp_after: Optional[int] = None
    eip_after: Optional[int] = None
    asm_context: str = "Desconhecido"
    mem_accesses: List[MemAccess] = field(default_factory=list)


@dataclass
class EmulatorState:
    trace: List[InstructionTrace] = field(default_factory=list)
    current_instruction: Optional[InstructionTrace] = None
    reason: Optional[TerminationReason] = None
    stack_base: int = 0
    stack_size: int = 0
    stack_map_base: int = 0
    stack_map_size: int = 0
    gadget_map: Dict[int, str] = field(default_factory=dict)


# ==============================================================================
# SCHEMAS
# ==============================================================================

SCHEMA_GADGET = {
    "type": "object",
    "properties": {
        "id": {"type": "string"},
        "address": {"type": "string"},
        "asm": {"type": "string"},
    },
    "required": ["id", "address", "asm"],
}


SCHEMA_FASE1 = {
    "type": "object",
    "properties": {
        "opcoes_equivalentes": {
            "type": "array",
            "items": {
                "type": "object",
                "properties": {
                    "sequencia_gadgets": {
                        "type": "array",
                        "items": SCHEMA_GADGET,
                    },
                    "explicacao": {"type": "string"},
                },
                "required": ["sequencia_gadgets", "explicacao"],
            },
        }
    },
    "required": ["opcoes_equivalentes"],
}


# A Fase 2 seleciona IDs.
# O endereço/assembly será reconstruído deterministicamente pelo código.
SCHEMA_FASE2 = {
    "type": "object",
    "properties": {
        "passos_selecionados": {
            "type": "array",
            "items": {
                "type": "object",
                "properties": {
                    "passo_index": {
                        "type": "integer"
                    },
                    "sequencia_escolhida": {
                        "type": "array",
                        "items": {
                            "type": "string"
                        }
                    }
                },
                "required": [
                    "passo_index",
                    "sequencia_escolhida"
                ]
            }
        },
        "analise_efeitos_colaterais": {
            "type": "string"
        },
        "layout_completo_pilha": {
            "type": "array",
            "items": {
                "type": "object",
                "properties": {
                    "slot": {"type": "integer"},
                    "passo_origem": {"type": "integer"},
                    "tipo": {"type": "string", "enum": ["GADGET_ADDR", "STACK_DATA", "PADDING_DUMMY"]},
                    "valor_hex": {"type": "string"},
                    "gadget_id": {"type": "string"}
                },
                "required": ["slot", "tipo", "valor_hex"]
            }
        }
    },
    "required": [
        "passos_selecionados",
        "analise_efeitos_colaterais",
        "layout_completo_pilha"
    ]
}


# ==============================================================================
# PROMPTS
# ==============================================================================

INSTRUCAO_SISTEMA_FASE1 = """
Você é um especialista em análise semântica de código x86 32-bit.

Sua tarefa é encontrar sequências de candidatos que sejam semanticamente
equivalentes ao bloco alvo, considerando a transformação do estado da
máquina causada pela execução da sequência.

IMPORTANTE:

Uma sequência NÃO é equivalente apenas porque consegue satisfazer a
POSTCONDITION final.

Para considerar uma sequência equivalente, compare obrigatoriamente:

1. REGISTRADORES:
   - registradores escritos;
   - valores produzidos nesses registradores;
   - registradores preservados;
   - dependências entre registradores.

2. PILHA:
   - valor de ESP antes e depois;
   - quantidade de bytes consumidos;
   - quantidade de bytes produzidos;
   - PUSH, POP, RET, RET N e instruções que modificam ESP;
   - posição relativa dos dados na pilha.

3. MEMÓRIA:
   - leituras relevantes;
   - escritas relevantes;
   - endereço das escritas;
   - quantidade de DWORDs/bytes escritos;
   - origem dos valores escritos.

4. CONTROLE DE FLUXO:
   - valor final de EIP;
   - origem do novo EIP;
   - comportamento de RET/RETN/RET N;
   - existência de saltos ou retornos indiretos.

5. FLAGS:
   - flags alteradas quando forem relevantes para a continuação
     da execução.

6. EFEITOS COLATERAIS:
   - qualquer alteração observável no estado da máquina deve ser
     considerada;
   - não presuma que um efeito colateral é irrelevante apenas porque
     uma POSTCONDITION final continua satisfeita.

REGRA FUNDAMENTAL DE EQUIVALÊNCIA:

A sequência candidata deve produzir uma transformação de estado
compatível com o bloco alvo.

NÃO considere equivalente uma sequência que apenas reproduza uma
postcondition enquanto produz efeitos colaterais incompatíveis.

Exemplo:

Alvo:
PUSHAD ; RETN

Candidato:
PUSH EDI ; RET

Mesmo que ambos possam produzir EIP == EDI, eles NÃO são equivalentes
porque PUSHAD modifica a memória da pilha de forma diferente de PUSH EDI.

Outro exemplo:

Alvo:
POP EAX ; RET

Candidato:
MOV EAX, [ESP] ; RET

Não assuma equivalência automaticamente: POP modifica ESP de forma
específica e a sequência candidata deve reproduzir exatamente os efeitos
observáveis relevantes.

EFEITOS POSTERIORES:

NÃO aceite "compensação posterior" como justificativa para declarar dois
blocos equivalentes.

A equivalência da Fase 1 é local ao bloco/seqüência analisado.

REGRAS DE IDENTIDADE:

- Use exclusivamente candidatos fornecidos.
- Nunca invente IDs.
- Nunca altere id, address ou asm.
- Cada gadget retornado deve existir literalmente no catálogo.
- Não substitua um gadget por sua descrição abstrata.

Quando houver qualquer diferença semântica relevante entre alvo e
candidato, rejeite o candidato.

Se nenhum candidato for semanticamente equivalente, retorne:

{
  "opcoes_equivalentes": []
}

Sua resposta deve ser exclusivamente um objeto JSON válido.
"""


def construir_prompt_fase1(
    gadget_especificacao: str,
    gadgets_disponiveis: str,
) -> str:

    return f"""
CONTEXTO DE ANÁLISE ESTÁTICA x86 32-bit:

BLOCO ALVO:

{gadget_especificacao}

CANDIDATOS DISPONÍVEIS:

{gadgets_disponiveis}

CRITÉRIO DE EQUIVALÊNCIA:

A tarefa NÃO é encontrar uma sequência que simplesmente satisfaça
a POSTCONDITION do bloco alvo.

A sequência candidata deve reproduzir, de forma semanticamente
compatível, os efeitos relevantes do bloco alvo.

Antes de aceitar um candidato, compare:

- EIP / transferência de controle;
- ESP e transformação da pilha;
- registradores escritos e preservados;
- leituras de memória;
- escritas de memória;
- quantidade e posição relativa das escritas na stack;
- consumo/produção de stack;
- RET / RETN / RET N;
- alterações de FLAGS relevantes;
- dependências entre operações.

Uma diferença em qualquer um desses aspectos pode tornar o candidato
NÃO EQUIVALENTE.

A POSTCONDITION é um requisito necessário, mas NÃO é suficiente para
estabelecer equivalência.

NÃO use raciocínio do tipo:

"ambos satisfazem EIP == X, portanto são equivalentes".

Esse raciocínio é inválido.

Também é inválido considerar um efeito colateral irrelevante apenas
porque ele poderia ser compensado por gadgets posteriores.

A equivalência deve ser julgada localmente para o bloco analisado.

Exemplo obrigatório:

Alvo:
PUSHAD ; RETN

Candidato:
PUSH EDI ; RET

=> REJEITAR.

Motivo: apesar de ambos poderem resultar em EIP derivado de EDI,
PUSHAD modifica a stack/memória de maneira diferente.

REGRAS:

1. Use exclusivamente os candidatos fornecidos.
2. Identifique no máximo 3 opções.
3. Uma opção só pode ser retornada se for semanticamente equivalente.
4. Não invente endereços.
5. Não altere strings de assembly.
6. Não crie gadgets inexistentes.
7. Preserve exatamente id, address e asm.
8. Se houver dúvida relevante sobre equivalência, rejeite o candidato.

A identidade do gadget é definida pelo catálogo.
Não substitua a identidade física de um gadget por uma representação
abstrata equivalente.

"""

INSTRUCAO_SISTEMA_FASE2 = """
Você é um construtor de layout de pilha x86 32-bit (ROP Chain).

Sua tarefa é selecionar as sequências da Fase 1 E construir o layout
físico da memória da pilha para a execução da cadeia.

O layout da pilha deve ser uma lista de slots ordenados.
Para cada slot, você deve definir o tipo:
- "GADGET_ADDR": Para colocar o endereço do gadget selecionado.
- "STACK_DATA": Para valores consumidos por POPs.
- "PADDING_DUMMY": Para lixo/espaço consumido por offsets (RET N, compensações).

Sua resposta deve ser estritamente em JSON.
"""


def construir_prompt_fase2(
    contexto_compacto: List[dict],
    postcondicoes_alvo: Dict[str, int],
) -> str:

    contexto_json = json.dumps(
        contexto_compacto,
        separators=(",", ":"),
        ensure_ascii=False,
    )

    if postcondicoes_alvo:
        postcondicoes_texto = "\n".join(
            f"{reg} == 0x{valor:08x}"
            for reg, valor in sorted(postcondicoes_alvo.items())
        )
    else:
        postcondicoes_texto = (
            "(nenhuma postcondition numérica)"
        )

    return f"""
CONTEXTO x86 32-bit:

POSTCONDIÇÕES FINAIS:

{postcondicoes_texto}

OPÇÕES POR PASSO:

{contexto_json}

TAREFA:
1. Escolha uma sequência válida para cada passo.
2. Construa o "layout_completo_pilha" com a representação exata de como a memória deve ser estruturada.

Responda somente com um JSON válido contendo estritamente as seguintes chaves:
- passos_selecionados
- analise_efeitos_colaterais
- layout_completo_pilha
"""


# ==============================================================================
# AMBIENTE DE EMULAÇÃO
# ==============================================================================

@dataclass
class EmulationEnvironment:
    initial_registers: Dict[str, int] = field(default_factory=dict)
    memory_values: Dict[int, int] = field(default_factory=dict)
    stack_base: int = STACK_BASE
    stack_size: int = STACK_SIZE
    stack_headroom: int = 0x2000

    @classmethod
    def from_json(cls, caminho: Path) -> "EmulationEnvironment":

        with open(caminho, "r", encoding="utf-8") as arquivo:
            dados = json.load(arquivo)

        registers = {
            nome.upper(): parse_uint32(valor)
            for nome, valor in dados.get("initial_registers", {}).items()
        }

        memory = {
            parse_uint32(endereco): parse_uint32(valor)
            for endereco, valor in dados.get("memory", {}).items()
        }

        return cls(
            initial_registers=registers,
            memory_values=memory,
            stack_base=parse_uint32(
                dados.get("stack_base", STACK_BASE)
            ),
            stack_size=parse_uint32(
                dados.get("stack_size", STACK_SIZE)
            ),
            stack_headroom=parse_uint32(
                dados.get("stack_headroom", 0x2000)
            ),
        )


def parse_uint32(valor) -> int:

    if isinstance(valor, int):
        return valor & 0xFFFFFFFF

    if isinstance(valor, str):

        valor = valor.strip()

        if valor.lower().startswith("0x"):
            return int(valor, 16) & 0xFFFFFFFF

        return int(valor, 10) & 0xFFFFFFFF

    raise ValueError(
        f"Valor inteiro inválido: {valor!r}"
    )


# ==============================================================================
# API GROQ
# ==============================================================================

def criar_cliente_groq() -> Groq:

    api_key = os.environ.get("GROQ_API_KEY")

    if not api_key:
        raise SystemExit(
            "Erro: Variável GROQ_API_KEY não definida no ambiente."
        )

    print("[*] Cliente Groq conectado com sucesso.")

    return Groq(api_key=api_key)


def executar_chamada_llm(
    cliente: Groq,
    modelo: str,
    prompt: str,
    schema_json: dict,
    instrucao_sistema: str,
    max_tokens_saida: int = 1000,
) -> str:

    prompt_completo = (
        f"{prompt}\n\n"
        "SUA RESPOSTA DEVE SER ESTRITAMENTE UM JSON VÁLIDO.\n\n"
        f"{json.dumps(schema_json, separators=(',', ':'), ensure_ascii=False)}"
    )

    espera = ESPERA_INICIAL

    for tentativa in range(1, TENTATIVAS_MAXIMAS + 1):

        try:

            parametros = {
                "model": modelo,
                "messages": [
                    {
                        "role": "system",
                        "content": instrucao_sistema,
                    },
                    {
                        "role": "user",
                        "content": prompt_completo,
                    },
                ],
                "temperature": 0.0,
                "max_tokens": max_tokens_saida,
                "response_format": {
                    "type": "json_object"
                },
            }

            response = cliente.chat.completions.create(
                **parametros
            )

            mensagem = response.choices[0].message

            conteudo = (
                mensagem.content
                or getattr(
                    mensagem,
                    "reasoning_content",
                    "",
                )
            )

            if not conteudo or not conteudo.strip():
                raise ValueError(
                    "Resposta retornada veio vazia."
                )

            return conteudo

        except RateLimitError as erro:
            mensagem_api = erro.message if hasattr(erro, 'message') else str(erro)
            
            print(
                f"\n[Rate Limit] A API recusou a chamada. Motivo exato:\n"
                f"-> {mensagem_api}\n"
                f"Tentativa {tentativa}/{TENTATIVAS_MAXIMAS}. Aguardando {espera}s..."
            )

            time.sleep(espera)

            espera = min(
                espera * 2,
                ESPERA_MAXIMA,
            )

        except Exception as erro:

            print(
                f"[Erro LLM] Tentativa {tentativa}/"
                f"{TENTATIVAS_MAXIMAS}: {erro}"
            )

            if tentativa < TENTATIVAS_MAXIMAS:
                time.sleep(espera)

    raise RuntimeError(
        "Falha persistente após tentativas."
    )


# ==============================================================================
# UTILITÁRIOS DE TEXTO / JSON
# ==============================================================================

def sanitizar_texto_assembly(texto: str) -> str:

    texto = re.sub(
        r"#.*$",
        "",
        texto,
        flags=re.MULTILINE,
    )

    texto = re.sub(
        r"//.*$",
        "",
        texto,
        flags=re.MULTILINE,
    )

    texto = re.sub(
        r"\[source:[^\]]+\]",
        "",
        texto,
        flags=re.IGNORECASE,
    )

    return texto


def extrair_json_valido(texto_resposta: str) -> dict:

    texto_limpo = texto_resposta.strip()

    match = re.search(
        r"```(?:json)?\s*(.*?)```",
        texto_limpo,
        flags=re.IGNORECASE | re.DOTALL,
    )

    if match:
        texto_limpo = match.group(1).strip()

    try:

        dados = json.loads(texto_limpo)

        if isinstance(dados, str):
            dados = json.loads(dados)

        if not isinstance(dados, dict):
            raise ValueError(
                "JSON retornado não é um objeto."
            )

        return dados

    except Exception:

        inicio = texto_limpo.find("{")
        fim = texto_limpo.rfind("}")

        if inicio != -1 and fim != -1:

            dados = json.loads(
                texto_limpo[
                    inicio:fim + 1
                ]
            )

            if isinstance(dados, str):
                dados = json.loads(dados)

            if not isinstance(dados, dict):
                raise ValueError(
                    "JSON extraído não é um objeto."
                )

            return dados

    raise ValueError(
        "Conversão JSON falhou."
    )


# ==============================================================================
# CARREGAMENTO DO CATÁLOGO
# ==============================================================================

def carregar_catalogo(
    caminho: Path,
) -> Tuple[
    Dict[int, str],
    Dict[str, str],
    Dict[str, GadgetInfo],
]:

    with open(
        caminho,
        "r",
        encoding="utf-8",
    ) as arquivo:
        conteudo = arquivo.read()

    if not conteudo.strip():
        raise ValueError(
            "Catálogo vazio."
        )

    decoder = json.JSONDecoder()

    objetos = []
    posicao = 0

    while posicao < len(conteudo):

        while (
            posicao < len(conteudo)
            and conteudo[posicao].isspace()
        ):
            posicao += 1

        if posicao >= len(conteudo):
            break

        objeto, posicao = decoder.raw_decode(
            conteudo,
            posicao,
        )

        objetos.append(objeto)

    candidatos_temporarios: Dict[
        int,
        List[str]
    ] = {}

    mapa_gadgets: Dict[
        str,
        str
    ] = {}

    gadgets_por_id: Dict[
        str,
        GadgetInfo
    ] = {}

    for obj in objetos:

        if not isinstance(obj, dict):
            continue

        if not isinstance(
            obj.get("target"),
            dict,
        ):
            continue

        if not isinstance(
            obj.get("candidate"),
            dict,
        ):
            continue

        target = obj["target"]
        candidate = obj["candidate"]

        gadget_id = str(
            candidate.get(
                "id",
                ""
            )
        ).strip()

        if not gadget_id:
            continue

        passo_index = target.get(
            "index"
        )

        if isinstance(
            passo_index,
            str,
        ):

            try:
                passo_index = int(
                    passo_index,
                    0,
                )

            except ValueError:
                continue

        if (
            not isinstance(
                passo_index,
                int,
            )
            or isinstance(
                passo_index,
                bool,
            )
        ):
            continue

        try:

            endereco_int = parse_uint32(
                candidate.get(
                    "address"
                )
            )

        except Exception:
            continue

        endereco_normalizado = (
            f"0x{endereco_int:08x}"
        )

        instrucoes = str(
            candidate.get(
                "asm",
                ""
            )
        ).strip()

        if not instrucoes:
            continue

        g_info = GadgetInfo(
            gadget_id=gadget_id,
            address=endereco_normalizado,
            asm=instrucoes,
        )

        gadgets_por_id[gadget_id] = g_info

        mapa_gadgets[
            endereco_normalizado
        ] = instrucoes

        candidatos_temporarios.setdefault(
            passo_index,
            [],
        ).append(
            f"{gadget_id} | "
            f"{endereco_normalizado} | "
            f"{instrucoes}"
        )

    candidatos_por_passo = {
        passo: "\n".join(linhas)
        for passo, linhas
        in sorted(
            candidatos_temporarios.items()
        )
    }

    return (
        candidatos_por_passo,
        mapa_gadgets,
        gadgets_por_id,
    )


def extrair_ids_candidatos(
    candidatos_texto: str,
) -> Set[str]:

    ids = set()

    for linha in candidatos_texto.splitlines():

        linha = linha.strip()

        if not linha:
            continue

        partes = [
            parte.strip()
            for parte
            in linha.split(
                "|",
                2,
            )
        ]

        if partes and partes[0]:
            ids.add(partes[0])

    return ids


# ==============================================================================
# CARREGAMENTO DA CADEIA
# ==============================================================================

def carregar_cadeia_alvo(
    caminho: Path,
) -> List[str]:

    with open(
        caminho,
        "r",
        encoding="utf-8",
    ) as arquivo:

        conteudo = sanitizar_texto_assembly(
            arquivo.read()
        )

    blocos = re.split(
        r"(?=^\[\d+\]\s*$)",
        conteudo,
        flags=re.MULTILINE,
    )

    resultado = []

    for bloco in blocos:

        bloco = bloco.strip()

        if bloco:
            resultado.append(bloco)

    return resultado


def extrair_postconditions(
    cadeia_alvo: List[str],
) -> Dict[str, int]:

    resultado: Dict[str, int] = {}

    regex = re.compile(
        r"POSTCONDITION:\s*"
        r"\n?\s*"
        r"([A-Za-z0-9]+)"
        r"\s*==\s*"
        r"(0x[0-9a-fA-F]+)",
        flags=re.IGNORECASE,
    )

    for bloco in cadeia_alvo:

        match = regex.search(bloco)

        if not match:
            continue

        registrador = (
            match.group(1)
            .upper()
        )

        valor = int(
            match.group(2),
            16,
        ) & 0xFFFFFFFF

        # Caso apareça mais de uma postcondition
        # numérica para o mesmo registrador ao longo
        # da cadeia, prevalece a última.
        resultado[registrador] = valor

    return resultado


def validar_arquivos_entrada(
    incluir_ambiente: bool = True,
) -> None:

    if not CAMINHO_TODOS_BLOCOS.exists():
        raise FileNotFoundError(
            f"Arquivo não encontrado: "
            f"{CAMINHO_TODOS_BLOCOS}"
        )

    if not CAMINHO_CADEIA_ALVO.exists():
        raise FileNotFoundError(
            f"Arquivo não encontrado: "
            f"{CAMINHO_CADEIA_ALVO}"
        )

    if (
        incluir_ambiente
        and not CAMINHO_AMBIENTE.exists()
    ):
        raise FileNotFoundError(
            f"Ambiente ausente: "
            f"{CAMINHO_AMBIENTE}"
        )


# ==============================================================================
# NORMALIZAÇÃO / BLINDAGEM DA FASE 1
# ==============================================================================

def normalizar_opcoes_fase1(
    resposta_opcoes: List[dict],
    candidatos_do_passo: str,
    gadgets_por_id: Dict[str, GadgetInfo],
) -> List[dict]:

    ids_validos_no_passo = extrair_ids_candidatos(
        candidatos_do_passo
    )

    opcoes_normalizadas = []

    for opcao in resposta_opcoes:

        if not isinstance(
            opcao,
            dict,
        ):
            continue

        sequencia = opcao.get(
            "sequencia_gadgets",
            [],
        )

        if not isinstance(
            sequencia,
            list,
        ):
            continue

        nova_sequencia = []
        invalida = False

        for gadget in sequencia:

            if not isinstance(
                gadget,
                dict,
            ):
                invalida = True
                break

            gadget_id = gadget.get("id")

            if not isinstance(
                gadget_id,
                str,
            ):
                invalida = True
                break

            gadget_id = gadget_id.strip()

            # O ID precisa existir NO PASSO atual.
            if gadget_id not in ids_validos_no_passo:
                invalida = True
                break

            # O ID precisa existir no catálogo global.
            info = gadgets_por_id.get(
                gadget_id
            )

            if info is None:
                invalida = True
                break

            # Blindagem:
            # ignoramos address/asm enviados pelo LLM
            # e reconstruímos a partir do catálogo.
            nova_sequencia.append(
                {
                    "id": info.gadget_id,
                    "address": info.address,
                    "asm": info.asm,
                }
            )

        if invalida or not nova_sequencia:
            continue

        opcoes_normalizadas.append(
            {
                "sequencia_gadgets": nova_sequencia,
                "explicacao": str(
                    opcao.get(
                        "explicacao",
                        ""
                    )
                ),
            }
        )

        if len(opcoes_normalizadas) >= 3:
            break

    return opcoes_normalizadas


# ==============================================================================
# FASE 1
# ==============================================================================

def executar_fase1(
    cliente: Groq,
    cadeia_original: List[str],
    candidatos_por_passo: Dict[int, str],
    gadgets_por_id: Dict[str, GadgetInfo],
) -> Dict[int, List[dict]]:

    print(
        "\n--- FASE 1: BUSCA DE "
        "EQUIVALÊNCIA SEMÂNTICA ---"
    )

    cache_blocos: Dict[
        int,
        List[dict]
    ] = {}

    for indice, gadget_especificacao in enumerate(
        cadeia_original
    ):

        passo_index = indice + 1

        candidatos_texto = (
            candidatos_por_passo.get(
                passo_index,
                "",
            )
        )

        prompt = construir_prompt_fase1(
            gadget_especificacao,
            candidatos_texto,
        )

        try:

            res = executar_chamada_llm(
                cliente,
                MODELO_FASE1,
                prompt,
                SCHEMA_FASE1,
                INSTRUCAO_SISTEMA_FASE1,
                1800,
            )

            dados = extrair_json_valido(
                res
            )

            opcoes_brutas = dados.get(
                "opcoes_equivalentes",
                [],
            )

            opcoes_normalizadas = (
                normalizar_opcoes_fase1(
                    opcoes_brutas,
                    candidatos_texto,
                    gadgets_por_id,
                )
            )

            cache_blocos[
                passo_index
            ] = opcoes_normalizadas

            print(
                f"Passo [{passo_index}/"
                f"{len(cadeia_original)}]: "
                f"{len(opcoes_normalizadas)} "
                f"opções válidas após "
                f"normalização."
            )

        except Exception as erro:

            print(
                f"Erro no Passo "
                f"{passo_index}: {erro}"
            )

            cache_blocos[
                passo_index
            ] = []

        if (
            indice + 1
            < len(cadeia_original)
        ):
            time.sleep(
                TEMPO_PROTECAO_COTA
            )

    return cache_blocos


# ==============================================================================
# CONSTRUÇÃO DO CONTEXTO DA FASE 2
# ==============================================================================

def extrair_postcondition_do_passo(
    especificacao: str,
) -> Optional[dict]:

    match = re.search(
        r"POSTCONDITION:\s*"
        r"\n?\s*"
        r"([A-Za-z0-9]+)"
        r"\s*==\s*"
        r"(0x[0-9a-fA-F]+)",
        especificacao,
        flags=re.IGNORECASE,
    )

    if not match:
        return None

    return {
        "registrador": match.group(1).upper(),
        "valor": match.group(2),
    }


def construir_contexto_compacto(
    cadeia_original: List[str],
    cache_blocos: Dict[int, List[dict]],
) -> List[dict]:

    contexto = []

    for indice, especificacao in enumerate(
        cadeia_original
    ):

        passo = indice + 1

        postcondition = (
            extrair_postcondition_do_passo(
                especificacao
            )
        )

        opcoes = []

        for opcao in cache_blocos.get(
            passo,
            [],
        ):

            if not isinstance(
                opcao,
                dict,
            ):
                continue

            seq = opcao.get(
                "sequencia_gadgets",
                [],
            )

            sequencia_normalizada = []

            for gadget in seq:

                if not isinstance(
                    gadget,
                    dict,
                ):
                    continue

                gadget_id = gadget.get("id")

                address = gadget.get(
                    "address"
                )

                asm = gadget.get(
                    "asm"
                )

                if not all(
                    isinstance(x, str)
                    and x.strip()
                    for x in (
                        gadget_id,
                        address,
                        asm,
                    )
                ):
                    continue

                # Mantemos TODOS os metadados.
                sequencia_normalizada.append(
                    {
                        "id": gadget_id,
                        "address": address,
                        "asm": asm,
                    }
                )

            if sequencia_normalizada:
                opcoes.append(
                    {
                        "sequencia_gadgets":
                            sequencia_normalizada
                    }
                )

        contexto.append(
            {
                "passo": passo,
                "objetivo": postcondition,
                "opcoes": opcoes,
            }
        )

    return contexto


# ==============================================================================
# NORMALIZAÇÃO / BLINDAGEM DA FASE 2
# ==============================================================================

def construir_opcoes_por_passo(
    contexto_compacto: List[dict],
) -> Dict[int, List[List[str]]]:

    resultado: Dict[
        int,
        List[List[str]]
    ] = {}

    for item in contexto_compacto:

        passo = item.get(
            "passo"
        )

        if not isinstance(
            passo,
            int,
        ):
            continue

        resultado[passo] = []

        for opcao in item.get(
            "opcoes",
            [],
        ):

            seq = opcao.get(
                "sequencia_gadgets",
                [],
            )

            ids = []

            for gadget in seq:

                gadget_id = gadget.get(
                    "id"
                )

                if isinstance(
                    gadget_id,
                    str,
                ):
                    ids.append(
                        gadget_id
                    )

            if ids:
                resultado[passo].append(ids)

    return resultado


def extrair_sequencias_selecionadas(
    resultado_llm: dict,
) -> Dict[int, List[str]]:

    selecionadas: Dict[
        int,
        List[str]
    ] = {}

    for item in resultado_llm.get(
        "passos_selecionados",
        [],
    ):

        if not isinstance(
            item,
            dict,
        ):
            continue

        passo = item.get(
            "passo_index"
        )

        seq = item.get(
            "sequencia_escolhida",
            [],
        )

        if (
            not isinstance(
                passo,
                int,
            )
            or not isinstance(
                seq,
                list,
            )
        ):
            continue

        ids = []

        for gadget_id in seq:

            if isinstance(
                gadget_id,
                str,
            ):
                gadget_id = gadget_id.strip()

                if gadget_id:
                    ids.append(
                        gadget_id
                    )

        selecionadas[
            passo
        ] = ids

    return selecionadas


def sequencia_esta_nas_opcoes(
    passo: int,
    sequencia: List[str],
    opcoes_por_passo: Dict[int, List[List[str]]],
) -> bool:

    opcoes = opcoes_por_passo.get(
        passo,
        [],
    )

    return sequencia in opcoes

def normalizar_layout_da_fase2(
    resultado_llm: dict,
    gadgets_por_id: Dict[str, GadgetInfo],
    contexto_compacto: List[dict],
) -> Tuple[
    List[dict],
    List[str],
]:

    erros = []

    layout = resultado_llm.get(
        "layout_completo_pilha",
        [],
    )

    if not isinstance(
        layout,
        list,
    ):
        return [], [
            "LAYOUT_FASE2 não é uma lista."
        ]

    opcoes_por_passo = (
        construir_opcoes_por_passo(
            contexto_compacto
        )
    )

    selecionadas = (
        extrair_sequencias_selecionadas(
            resultado_llm
        )
    )

    layout_normalizado = []

    # --------------------------------------------------------------------------
    # 1. Validar as sequências escolhidas
    # --------------------------------------------------------------------------

    for passo, sequencia in selecionadas.items():

        if not sequencia:
            erros.append(
                f"Passo {passo}: "
                "sequência vazia."
            )
            continue

        if not sequencia_esta_nas_opcoes(
            passo,
            sequencia,
            opcoes_por_passo,
        ):
            erros.append(
                f"Passo {passo}: "
                f"sequência selecionada "
                f"{sequencia} não corresponde "
                "a nenhuma opção fornecida pela Fase 1."
            )

    # --------------------------------------------------------------------------
    # 2. Normalizar cada slot
    # --------------------------------------------------------------------------

    for item in layout:

        if not isinstance(
            item,
            dict,
        ):
            erros.append(
                "Layout contém item que não é objeto."
            )
            continue

        novo_item = dict(item)

        tipo = novo_item.get(
            "tipo"
        )

        passo = novo_item.get(
            "passo_origem"
        )

        if tipo == "GADGET_ADDR":

            gadget_id = novo_item.get(
                "gadget_id"
            )

            if not isinstance(
                gadget_id,
                str,
            ):
                erros.append(
                    f"Slot {novo_item.get('slot')}: "
                    "GADGET_ADDR sem gadget_id."
                )
                continue

            gadget_id = gadget_id.strip()

            info = gadgets_por_id.get(
                gadget_id
            )

            if info is None:
                erros.append(
                    f"Slot {novo_item.get('slot')}: "
                    f"gadget_id '{gadget_id}' "
                    "não existe no catálogo."
                )
                continue

            if not isinstance(
                passo,
                int,
            ):
                erros.append(
                    f"Slot {novo_item.get('slot')}: "
                    "GADGET_ADDR sem passo_origem válido."
                )
                continue

            seq_selecionada = selecionadas.get(
                passo,
                [],
            )

            if gadget_id not in seq_selecionada:
                erros.append(
                    f"Slot {novo_item.get('slot')}: "
                    f"gadget {gadget_id} "
                    f"não pertence à sequência "
                    f"selecionada do passo {passo}."
                )
                continue

            # ------------------------------------------------------------------
            # BLINDAGEM PRINCIPAL
            # ------------------------------------------------------------------
            # O LLM pode ter enviado:
            #
            # valor_hex = 0x00000000
            # gadget_asm = "mov eax,..."
            #
            # Isso é simplesmente ignorado.
            #
            # A identidade REAL vem exclusivamente do catálogo.
            # ------------------------------------------------------------------

            novo_item[
                "gadget_id"
            ] = info.gadget_id

            novo_item[
                "valor_hex"
            ] = info.address

            novo_item[
                "gadget_asm"
            ] = info.asm

        elif tipo in {
            "STACK_DATA",
            "PADDING_DUMMY",
        }:

            # Esses tipos podem usar valor_hex produzido pelo LLM.
            # Apenas verificamos posteriormente se o valor é DWORD válido.
            pass

        else:

            erros.append(
                f"Slot {novo_item.get('slot')}: "
                f"tipo inválido '{tipo}'."
            )

        layout_normalizado.append(
            novo_item
        )

    # --------------------------------------------------------------------------
    # 3. Validar pertencimento dos gadgets ao conjunto escolhido/disponível
    # --------------------------------------------------------------------------

    ids_selecionados = set()

    for passo, sequencia in selecionadas.items():
        for gadget_id in sequencia:
            ids_selecionados.add(gadget_id)

    for item in layout_normalizado:

        if item.get("tipo") != "GADGET_ADDR":
            continue

        gadget_id = item.get("gadget_id")
        passo = item.get("passo_origem")

        if not isinstance(gadget_id, str):
            erros.append(
                f"Slot {item.get('slot')}: "
                "GADGET_ADDR sem gadget_id."
            )
            continue

        if not isinstance(passo, int):
            erros.append(
                f"Slot {item.get('slot')}: "
                "GADGET_ADDR sem passo_origem válido."
            )
            continue

        # O gadget usado no layout precisa ter sido selecionado
        # em passos_selecionados.
        if gadget_id not in ids_selecionados:
            erros.append(
                f"Slot {item.get('slot')}: "
                f"gadget {gadget_id} aparece no layout, "
                "mas não foi selecionado em passos_selecionados."
            )

        # O gadget também precisa pertencer às opções válidas
        # do passo correspondente.
        seq_do_passo = selecionadas.get(
            passo,
            []
        )

        if gadget_id not in seq_do_passo:
            erros.append(
                f"Slot {item.get('slot')}: "
                f"gadget {gadget_id} não pertence "
                f"à sequência selecionada do passo {passo}."
            )

    return layout_normalizado, erros


# ==============================================================================
# VALIDAÇÃO E UNICORN
# ==============================================================================

def validar_layout_pilha(
    layout_pilha: List[Dict],
) -> List[str]:

    erros = []

    if not layout_pilha:
        return [
            "ERRO ESTRUTURAL: "
            "O layout da pilha está vazio."
        ]

    # Primeiro item fisicamente precisa ser GADGET_ADDR.
    if (
        layout_pilha[0].get("tipo")
        != "GADGET_ADDR"
    ):
        erros.append(
            "ERRO ESTRUTURAL FATAL: "
            "O slot 0 DEVE ser do tipo GADGET_ADDR."
        )

    for indice, item in enumerate(
        layout_pilha
    ):

        if item.get("slot") != indice:
            erros.append(
                f"ERRO ESTRUTURAL: "
                f"Slot declarado como "
                f"{item.get('slot')} "
                f"na posição {indice}."
            )

        tipo = item.get(
            "tipo"
        )

        if tipo not in {
            "GADGET_ADDR",
            "STACK_DATA",
            "PADDING_DUMMY",
        }:
            erros.append(
                f"ERRO ESTRUTURAL: "
                f"Slot {indice} possui tipo "
                f"inválido '{tipo}'."
            )

        try:

            valor = parse_uint32(
                item.get(
                    "valor_hex"
                )
            )

            item["valor_hex"] = (
                f"0x{valor:08x}"
            )

        except Exception:

            erros.append(
                f"ERRO ESTRUTURAL: "
                f"Slot {indice} possui "
                "valor_hex inválido."
            )

    return erros


def validar_gadgets_do_layout(
    layout_pilha: List[Dict],
    gadgets_por_id: Dict[str, GadgetInfo],
) -> List[str]:

    erros = []

    for indice, item in enumerate(
        layout_pilha
    ):

        if (
            item.get("tipo")
            != "GADGET_ADDR"
        ):
            continue

        gadget_id = item.get(
            "gadget_id"
        )

        info = (
            gadgets_por_id.get(
                gadget_id
            )
            if isinstance(
                gadget_id,
                str,
            )
            else None
        )

        if info is None:
            erros.append(
                f"ERRO ESTRUTURAL: "
                f"Slot {indice} (GADGET_ADDR) "
                f"informou ID '{gadget_id}' "
                "ausente no catálogo."
            )
            continue

        # Endereço deve ser SEMPRE o endereço do catálogo.
        try:

            endereco_layout = parse_uint32(
                item.get(
                    "valor_hex"
                )
            )

            endereco_catalogo = parse_uint32(
                info.address
            )

            if endereco_layout != endereco_catalogo:
                erros.append(
                    f"ERRO ESTRUTURAL: "
                    f"Slot {indice} (ID {gadget_id}) "
                    f"declarou endereço "
                    f"'{item.get('valor_hex')}', "
                    f"mas o catálogo exige "
                    f"'{info.address}'."
                )

        except Exception:

            erros.append(
                f"ERRO ESTRUTURAL: "
                f"Slot {indice} possui "
                "endereço malformado."
            )

        # Assembly deve ser exatamente o catálogo.
        asm_declarado = str(
            item.get(
                "gadget_asm",
                ""
            )
        ).strip()

        if asm_declarado != info.asm.strip():

            erros.append(
                f"ERRO ESTRUTURAL: "
                f"Slot {indice} (ID {gadget_id}) "
                f"declarou asm '{asm_declarado}', "
                f"mas o catálogo exige "
                f"'{info.asm}'."
            )

    return erros


# ==============================================================================
# ASSEMBLY / MEMÓRIA
# ==============================================================================

def compilar_assembly(
    instrucoes: str,
) -> bytes:

    ks = keystone.Ks(
        keystone.KS_ARCH_X86,
        keystone.KS_MODE_32,
    )

    encoding, _ = ks.asm(
        instrucoes
        .replace(";", "\n")
        .replace(
            "DWORD PTR DS:",
            "DWORD PTR ",
        )
    )

    return bytes(encoding)


def alinhar_pagina(
    endereco: int,
) -> int:

    return endereco & ~(
        PAGE_SIZE - 1
    )


def mapear_pagina_se_necessario(
    mu: Uc,
    endereco: int,
    paginas_mapeadas: set,
) -> None:

    pagina = alinhar_pagina(
        endereco
    )

    if pagina not in paginas_mapeadas:

        mu.mem_map(
            pagina,
            PAGE_SIZE,
            UC_PROT_ALL,
        )

        paginas_mapeadas.add(
            pagina
        )


def ler_registradores(
    mu: Uc,
) -> Dict[str, int]:

    return {
        nome: mu.reg_read(
            constante
        )
        for nome, constante
        in REGISTRADORES_X86.items()
    } | {
        "EIP": mu.reg_read(
            UC_X86_REG_EIP
        ),
        "ESP": mu.reg_read(
            UC_X86_REG_ESP
        ),
    }


# ==============================================================================
# HOOKS
# ==============================================================================

def hook_code(
    mu,
    address,
    size,
    state: EmulatorState,
):

    # Fecha instrução anterior.
    if state.current_instruction:

        state.current_instruction.esp_after = (
            mu.reg_read(
                UC_X86_REG_ESP
            )
        )

        state.current_instruction.eip_after = (
            address
        )

        state.trace.append(
            state.current_instruction
        )

    asm_str = state.gadget_map.get(
        address,
        "offset interno / instrução intermediária",
    )

    state.current_instruction = (
        InstructionTrace(
            step_index=len(
                state.trace
            ),
            eip=address,
            esp_before=mu.reg_read(
                UC_X86_REG_ESP
            ),
            asm_context=asm_str,
            mem_accesses=[],
        )
    )


def hook_mem_access(
    mu,
    access,
    address,
    size,
    value,
    state: EmulatorState,
):

    if not state.current_instruction:
        return

    is_write = (
        access == UC_MEM_WRITE
    )

    is_stack = (
        state.stack_map_base
        <= address
        <
        (
            state.stack_map_base
            + state.stack_map_size
        )
    )

    if not is_write:

        try:

            real_value = int.from_bytes(
                mu.mem_read(
                    address,
                    size,
                ),
                byteorder="little",
            )

        except Exception:

            real_value = 0

    else:

        real_value = value

    state.current_instruction.mem_accesses.append(
        MemAccess(
            is_write=is_write,
            address=address,
            size=size,
            value=real_value,
            is_stack=is_stack,
        )
    )


def hook_mem_invalid(
    mu,
    access,
    address,
    size,
    value,
    state: EmulatorState,
):

    if access == UC_MEM_FETCH_UNMAPPED:

        state.reason = (
            TerminationReason.MEM_UNMAPPED_FETCH
        )

    elif access == UC_MEM_READ_UNMAPPED:

        state.reason = (
            TerminationReason.MEM_UNMAPPED_READ
        )

    elif access == UC_MEM_WRITE_UNMAPPED:

        state.reason = (
            TerminationReason.MEM_UNMAPPED_WRITE
        )

    else:

        state.reason = (
            TerminationReason.EMULATION_ERROR
        )

    return False


# ==============================================================================
# EMULAÇÃO
# ==============================================================================

def emular_pilha_unicorn(
    layout_pilha: List[Dict],
    mapa_gadgets: Dict[str, str],
    gadgets_por_id: Dict[str, GadgetInfo],
    ambiente: EmulationEnvironment,
    postcondicoes_alvo: Dict[str, int],
) -> Tuple[
    bool,
    Dict[str, int],
    List[str],
    Optional[EmulatorState],
]:

    erros_layout = validar_layout_pilha(
        layout_pilha
    )

    erros_gadgets = validar_gadgets_do_layout(
        layout_pilha,
        gadgets_por_id,
    )

    erros = (
        erros_layout
        + erros_gadgets
    )

    if erros:
        return (
            False,
            {},
            erros,
            None,
        )

    mu = Uc(
        UC_ARCH_X86,
        UC_MODE_32,
    )

    paginas_mapeadas = set()

    stack_map_base = (
        ambiente.stack_base
        - ambiente.stack_headroom
    )

    stack_map_size = (
        ambiente.stack_size
        + ambiente.stack_headroom
    )

    estado = EmulatorState(
        stack_base=ambiente.stack_base,
        stack_size=ambiente.stack_size,
        stack_map_base=stack_map_base,
        stack_map_size=stack_map_size,
        gadget_map={
            int(
                endereco,
                16,
            ): asm
            for endereco, asm
            in mapa_gadgets.items()
        },
    )

    try:

        # ----------------------------------------------------------------------
        # SENTINELA
        # ----------------------------------------------------------------------

        mu.mem_map(
            SENTINEL_ADDRESS,
            PAGE_SIZE,
            UC_PROT_READ | UC_PROT_EXEC,
        )

        paginas_mapeadas.add(
            SENTINEL_ADDRESS
        )

        # ----------------------------------------------------------------------
        # STACK
        # ----------------------------------------------------------------------

        mu.mem_map(
            stack_map_base,
            stack_map_size,
            UC_PROT_ALL,
        )

        for endereco in range(
            stack_map_base,
            stack_map_base + stack_map_size,
            PAGE_SIZE,
        ):
            paginas_mapeadas.add(
                endereco
            )

        # ----------------------------------------------------------------------
        # REGISTRADORES
        # ----------------------------------------------------------------------

        for nome, constante in REGISTRADORES_X86.items():

            mu.reg_write(
                constante,
                ambiente.initial_registers.get(
                    nome,
                    0,
                )
                & 0xFFFFFFFF,
            )

        # ----------------------------------------------------------------------
        # MEMÓRIA EXTERNA
        # ----------------------------------------------------------------------

        for endereco, valor in (
            ambiente.memory_values.items()
        ):

            mapear_pagina_se_necessario(
                mu,
                endereco,
                paginas_mapeadas,
            )

            mu.mem_write(
                endereco,
                struct.pack(
                    "<I",
                    valor
                    & 0xFFFFFFFF,
                ),
            )

        # ----------------------------------------------------------------------
        # GADGETS
        # ----------------------------------------------------------------------

        for endereco_str, asm in mapa_gadgets.items():

            endereco = int(
                endereco_str,
                16,
            )

            opcodes = compilar_assembly(
                asm
            )

            if not opcodes:
                raise ValueError(
                    f"Gadget {endereco_str} "
                    f"não gerou bytes: {asm}"
                )

            for offset in range(
                0,
                len(opcodes),
                PAGE_SIZE,
            ):

                mapear_pagina_se_necessario(
                    mu,
                    endereco + offset,
                    paginas_mapeadas,
                )

            mu.mem_write(
                endereco,
                opcodes,
            )

        # ----------------------------------------------------------------------
        # LAYOUT DA STACK
        # ----------------------------------------------------------------------

        dados_pilha = bytearray()

        for item in layout_pilha:

            valor = parse_uint32(
                item.get(
                    "valor_hex"
                )
            )

            dados_pilha.extend(
                struct.pack(
                    "<I",
                    valor,
                )
            )

        # Terminação lógica formal.
        dados_pilha.extend(
            struct.pack(
                "<I",
                SENTINEL_ADDRESS,
            )
        )

        if (
            len(dados_pilha)
            > ambiente.stack_size
        ):
            return (
                False,
                {},
                [
                    "Layout excede stack_size."
                ],
                estado,
            )

        mu.mem_write(
            ambiente.stack_base,
            bytes(dados_pilha),
        )

        # ----------------------------------------------------------------------
        # HOOKS
        # ----------------------------------------------------------------------

        mu.hook_add(
            UC_HOOK_CODE,
            hook_code,
            user_data=estado,
        )

        mu.hook_add(
            UC_HOOK_MEM_READ
            | UC_HOOK_MEM_WRITE,
            hook_mem_access,
            user_data=estado,
        )

        mu.hook_add(
            UC_HOOK_MEM_FETCH_UNMAPPED
            | UC_HOOK_MEM_READ_UNMAPPED
            | UC_HOOK_MEM_WRITE_UNMAPPED,
            hook_mem_invalid,
            user_data=estado,
        )

        # ----------------------------------------------------------------------
        # BOOT
        # ----------------------------------------------------------------------

        mu.reg_write(
            UC_X86_REG_ESP,
            ambiente.stack_base + 4,
        )

        primeiro_gadget = parse_uint32(
            layout_pilha[0][
                "valor_hex"
            ]
        )

        try:

            mu.emu_start(
                primeiro_gadget,
                SENTINEL_ADDRESS,
                count=MAX_INSTRUCOES_EMULACAO,
            )

            if estado.reason is None:

                eip_final = mu.reg_read(
                    UC_X86_REG_EIP
                )

                if (
                    eip_final
                    == SENTINEL_ADDRESS
                ):
                    estado.reason = (
                        TerminationReason.SUCCESS_SENTINEL
                    )

                else:
                    estado.reason = (
                        TerminationReason.TIMEOUT_INSTRUCTIONS
                    )

        except UcError as erro:

            if estado.reason is None:

                estado.reason = (
                    TerminationReason.EMULATION_ERROR
                )

                erros.append(
                    f"Exceção nativa: {erro}"
                )

        # ----------------------------------------------------------------------
        # FECHAR ÚLTIMA INSTRUÇÃO
        # ----------------------------------------------------------------------

        if state_current := estado.current_instruction:

            state_current.esp_after = (
                mu.reg_read(
                    UC_X86_REG_ESP
                )
            )

            state_current.eip_after = (
                mu.reg_read(
                    UC_X86_REG_EIP
                )
            )

            estado.trace.append(
                state_current
            )

            estado.current_instruction = None

        regs_finais = ler_registradores(
            mu
        )

        # ----------------------------------------------------------------------
        # VALIDAÇÃO DAS POSTCONDITIONS
        # ----------------------------------------------------------------------
        falhas_post = validar_postcondicoes(
            regs_finais, 
            postcondicoes_alvo
        )

        # Atualiza o motivo de término baseado nas postconditions
        if not falhas_post:
            estado.reason = TerminationReason.POSTCONDITION_SATISFIED
        elif estado.reason is None:
            if regs_finais["EIP"] == SENTINEL_ADDRESS:
                estado.reason = TerminationReason.SUCCESS_SENTINEL
            else:
                estado.reason = TerminationReason.TIMEOUT_INSTRUCTIONS

        # Sucesso se atingiu as postconditions OU se terminou no sentinela sem quebrar
        sucesso = estado.reason in {
            TerminationReason.POSTCONDITION_SATISFIED,
            TerminationReason.SUCCESS_SENTINEL,
        }

        if sucesso:
            return (
                True,
                regs_finais,
                [],
                estado,
            )

        # Se falhou, adicionamos as falhas de postcondition aos erros
        if falhas_post:
            erros.extend(falhas_post)
            
        erros.append(
            "Término Lógico Frustrado: "
            + (
                estado.reason.value
                if estado.reason
                else "Indefinido"
            )
        )

        return (
            False,
            regs_finais,
            erros,
            estado,
        )

    except Exception as erro:

        erros.append(
            f"Falha de sistema preparatório: "
            f"{erro}"
        )

        return (
            False,
            {},
            erros,
            estado,
        )


# ==============================================================================
# AUDITORIA CONCRETA DA STACK
# ==============================================================================

def auditar_consumo_stack(
    layout_pilha: List[Dict],
    trace: List[InstructionTrace],
    stack_base: int,
) -> List[str]:

    erros_auditoria = []

    for item in layout_pilha:

        slot = item.get(
            "slot",
            -1,
        )

        if not isinstance(
            slot,
            int,
        ):
            continue

        if slot < 0:
            continue

        slot_addr = (
            stack_base
            + slot * 4
        )

        tipo_declarado = item.get(
            "tipo"
        )

        if slot == 0:

            item[
                "status_consumo"
            ] = (
                "START_EIP (Harness Boot)"
            )

            continue

        acessos = []

        for step in trace:

            for mem in step.mem_accesses:

                if mem.address == slot_addr:

                    acessos.append(
                        (step, mem)
                    )

        if acessos:

            primeiro_step, primeiro_mem = (
                acessos[0]
            )

            if primeiro_mem.is_write:

                status = "STACK_WRITE"

            else:

                if (
                    primeiro_step.eip_after
                    == primeiro_mem.value
                ):

                    status = (
                        "CONTROL_FLOW_TARGET"
                    )

                else:

                    status = "DATA_READ"

            item[
                "status_consumo"
            ] = (
                f"{status} "
                f"(via EIP: "
                f"{hex(primeiro_step.eip)})"
            )

            if (
                tipo_declarado
                == "PADDING_DUMMY"
            ):

                erros_auditoria.append(
                    f"FALHA LÓGICA: "
                    f"Slot {slot} declarado "
                    f"PADDING, mas sofreu "
                    f"{status}."
                )

            elif (
                tipo_declarado
                == "STACK_DATA"
                and status
                == "CONTROL_FLOW_TARGET"
            ):

                erros_auditoria.append(
                    f"FALHA LÓGICA: "
                    f"Slot {slot} declarado "
                    f"STACK_DATA, mas a CPU "
                    f"saltou para o seu valor "
                    f"({hex(primeiro_mem.value)})."
                )

            elif (
                tipo_declarado
                == "GADGET_ADDR"
                and status
                == "DATA_READ"
            ):

                erros_auditoria.append(
                    f"FALHA LÓGICA: "
                    f"Slot {slot} declarado "
                    f"GADGET_ADDR, mas foi "
                    f"lido como dado genérico."
                )

        else:

            bypassado = False

            for step in trace:

                if (
                    step.esp_after is not None
                    and step.esp_before <= slot_addr < step.esp_after
                ):

                    bypassado = True
                    break

            if bypassado:

                item[
                    "status_consumo"
                ] = "BYPASSED (Unread)"

                if (
                    tipo_declarado
                    != "PADDING_DUMMY"
                ):

                    erros_auditoria.append(
                        f"FALHA LÓGICA: "
                        f"Slot {slot} declarado "
                        f"{tipo_declarado}, mas foi "
                        "bypassado pelo ESP."
                    )

            else:

                item[
                    "status_consumo"
                ] = "NOT REACHED"

                if (
                    tipo_declarado
                    != "PADDING_DUMMY"
                ):

                    erros_auditoria.append(
                        f"FALHA LÓGICA: "
                        f"Slot {slot} declarado "
                        f"{tipo_declarado}, mas a CPU "
                        "nunca alcançou esse endereço."
                    )

    return erros_auditoria


# ==============================================================================
# FASE 2
# ==============================================================================

def executar_fase2(
    cliente: Groq,
    cadeia_original: List[str],
    cache_blocos: Dict[int, List[dict]],
    mapa_gadgets: Dict[str, str],
    gadgets_por_id: Dict[str, GadgetInfo],
    postcondicoes_alvo: Dict[str, int],
    ambiente: EmulationEnvironment,
) -> dict:

    print(
        "\n--- FASE 2: SÍNTESE DA PILHA "
        "COM EMULAÇÃO UNICORN ---"
    )

    contexto_compacto = (
        construir_contexto_compacto(
            cadeia_original,
            cache_blocos,
        )
    )

    prompt_base = construir_prompt_fase2(
        contexto_compacto,
        postcondicoes_alvo,
    )

    feedback_unicorn = ""

    resultado_final: dict = {
        "status_validacao":
            "NÃO VALIDADO",
        "stack_base_usado":
            ambiente.stack_base,
    }

    for ciclo in range(
        MAX_REFLEXION_LOOPS + 1
    ):

        prompt_atual = prompt_base

        if feedback_unicorn:

            prompt_atual += (
                "\n\n"
                "ERROS DETECTADOS NA TENTATIVA ANTERIOR:\n"
                f"{feedback_unicorn}\n\n"
                "Corrija o layout mantendo estritamente "
                "as identidades e opções disponíveis."
            )

        try:

            resposta = executar_chamada_llm(
                cliente,
                MODELO_FASE2,
                prompt_atual,
                SCHEMA_FASE2,
                INSTRUCAO_SISTEMA_FASE2,
                2000,
            )

            dados_llm = extrair_json_valido(
                resposta
            )

            # ------------------------------------------------------------------
            # BLINDAGEM / NORMALIZAÇÃO
            # ------------------------------------------------------------------

            layout_atual, erros_normalizacao = (
                normalizar_layout_da_fase2(
                    dados_llm,
                    gadgets_por_id,
                    contexto_compacto,
                )
            )

            resultado_final.update(
                {
                    "passos_selecionados":
                        dados_llm.get(
                            "passos_selecionados",
                            []
                        ),
                    "analise_efeitos_colaterais":
                        dados_llm.get(
                            "analise_efeitos_colaterais",
                            "",
                        ),
                    "layout_completo_pilha":
                        layout_atual,
                }
            )

            if erros_normalizacao:

                resultado_final[
                    "status_validacao"
                ] = "NÃO VALIDADO"

                resultado_final[
                    "erros_finais"
                ] = erros_normalizacao

                print(
                    "\n[!] Falhas na normalização "
                    "da Fase 2:"
                )

                for erro in erros_normalizacao:
                    print(
                        f"    - {erro}"
                    )

                feedback_unicorn = (
                    "\n".join(
                        erros_normalizacao
                    )
                )

                continue

            # ------------------------------------------------------------------
            # EMULAÇÃO
            # ------------------------------------------------------------------

            (
                sucesso_emulacao,
                registradores_finais,
                erros_emulacao,
                emu_state,
            ) = emular_pilha_unicorn(
                layout_atual,
                mapa_gadgets,
                gadgets_por_id,
                ambiente,
                postcondicoes_alvo,
            )

            resultado_final[
                "trace_execucao"
            ] = emu_state

            resultado_final[
                "registradores_finais"
            ] = registradores_finais

            if emu_state is None:

                todas_falhas = (
                    erros_emulacao
                )

                trace_str = ""

            else:

                erros_postcondicoes = (
                    validar_postcondicoes(
                        registradores_finais,
                        postcondicoes_alvo,
                    )
                )

                erros_auditoria = (
                    auditar_consumo_stack(
                        layout_atual,
                        emu_state.trace,
                        ambiente.stack_base,
                    )
                )

                todas_falhas = (
                    erros_emulacao
                    + erros_postcondicoes
                    + erros_auditoria
                )

                trace_str = ""

                if emu_state.trace:

                    ultimos = emu_state.trace[-5:]

                    trace_str = (
                        "\nÚltimas 5 instruções (Trace Concreto):\n"
                        + "\n".join(
                            [
                                (
                                    f" -> EIP: {hex(t.eip)} | "
                                    f"ESP: {hex(t.esp_before)} -> "
                                    f"{hex(t.esp_after) if t.esp_after is not None else '?'} | "
                                    f"ASM: {t.asm_context}"
                                )
                                for t in ultimos
                            ]
                        )
                    )
            resultado_final[
                "erros_finais"
            ] = todas_falhas

            if (
                not todas_falhas
                and sucesso_emulacao
            ):

                print(
                    "\n[OK] Validação estrutural, "
                    "semântica e execução "
                    "aprovadas."
                )

                resultado_final[
                    "status_validacao"
                ] = "VALIDADO"

                return resultado_final

            feedback_unicorn = (
                "\n".join(
                    todas_falhas
                )
                + trace_str
            )

            print(
                "\n[!] Divergências/Falhas "
                "na Execução:"
            )

            for erro in todas_falhas:

                print(
                    f"    - {erro}"
                )

            print("[*] Aguardando 60s antes da reflexão para não estourar a cota...")
            time.sleep(60)

        except Exception as erro:

            print(
                "\n[!] Falha na compilação "
                f"da Fase 2: {erro}"
            )

            feedback_unicorn = (
                f"Falha interna: {erro}"
            )

    print("[*] Aguardando 60s antes da reflexão para não estourar a cota...")
    time.sleep(60)

    return resultado_final


# ==============================================================================
# POSTCONDITIONS
# ==============================================================================

def validar_postcondicoes(
    regs_obtidos: Dict[str, int],
    postcondicoes: Dict[str, int],
) -> List[str]:

    falhas = []

    for reg, valor_esperado in (
        postcondicoes.items()
    ):

        valor_real = regs_obtidos.get(
            reg
        )

        if valor_real != valor_esperado:

            falhas.append(
                f"{reg}: Esperado "
                f"{hex(valor_esperado)}, "
                f"obtido "
                f"{hex(valor_real) if valor_real is not None else 'N/A'}."
            )

    return falhas


# ==============================================================================
# RELATÓRIO
# ==============================================================================

def gerar_relatorio(
    resultado_final: dict,
    stack_base: int,
) -> str:

    status = resultado_final.get(
        "status_validacao",
        "DESCONHECIDO",
    )

    linhas = [
        f"=== STATUS FINAL: {status} ===",
        "",
        "=== LAYOUT PROPOSTO PELO MODELO vs. AUDITORIA CONCRETA ===",
        (
            f"{'Slot':<5} | "
            f"{'Tipo':<14} | "
            f"{'Endereço Físico':<16} | "
            f"{'Valor (Hex)':<12} | "
            f"{'Auditoria de Hardware':<35} | "
            f"{'Detalhes'}"
        ),
        "-" * 135,
    ]

    for item in resultado_final.get(
        "layout_completo_pilha",
        [],
    ):

        slot = item.get("slot", 0)

        phys_addr = hex(
            stack_base + (slot * 4)
        )

        linhas.append(
            f"{slot:<5} | "
            f"{item.get('tipo', ''):<14} | "
            f"{phys_addr:<16} | "
            f"{item.get('valor_hex', ''):<12} | "
            f"{item.get('status_consumo', 'N/A'):<35} | "
            f"{item.get('detalhes', '')}"
        )

    erros = resultado_final.get(
        "erros_finais",
        [],
    )

    if erros:

        linhas.extend(
            [
                "",
                "=== ERROS / FALHAS LÓGICAS ===",
            ]
        )

        for erro in erros:
            linhas.append(
                f"- {erro}"
            )

    regs = resultado_final.get(
        "registradores_finais",
        {},
    )

    if regs:

        linhas.extend(
            [
                "",
                "=== ESTADO FINAL DA CPU ===",
            ]
        )

        linhas.append(
            " | ".join(
                f"{nome}: {hex(valor)}"
                for nome, valor in regs.items()
            )
        )

    emu_state = resultado_final.get(
        "trace_execucao"
    )

    if (
        emu_state is not None
        and emu_state.trace
    ):

        linhas.extend(
            [
                "",
                "=== TRACE DE EXECUÇÃO E MEMÓRIA ===",
                "",
            ]
        )

        for trace in emu_state.trace:

            esp_after = (
                hex(trace.esp_after)
                if trace.esp_after is not None
                else "N/A"
            )

            eip_after = (
                hex(trace.eip_after)
                if trace.eip_after is not None
                else "N/A"
            )

            linhas.append(
                (
                    f"[{trace.step_index:03}] "
                    f"EIP: {hex(trace.eip)} -> {eip_after} | "
                    f"ESP: {hex(trace.esp_before)} -> {esp_after} | "
                    f"ASM: {trace.asm_context}"
                )
            )

            for mem in trace.mem_accesses:

                op = (
                    "WRITE"
                    if mem.is_write
                    else "READ"
                )

                loc = (
                    "STACK"
                    if mem.is_stack
                    else "DATA"
                )

                linhas.append(
                    (
                        f"      -> {op} [{loc}]: "
                        f"Addr {hex(mem.address)} | "
                        f"Size {mem.size} | "
                        f"Val {hex(mem.value)}"
                    )
                )

    return "\n".join(linhas)


def salvar_resultado(
    resultado_texto: str,
) -> None:

    with open(
        ARQUIVO_SAIDA,
        "w",
        encoding="utf-8",
    ) as arquivo:

        arquivo.write(
            resultado_texto
        )

    print(
        f"\n[OK] Relatório escrito em: "
        f"'{ARQUIVO_SAIDA}'"
    )


# ==============================================================================
# ENTRY POINT
# ==============================================================================

def main() -> None:

    print(
        "=================================================="
    )

    print(
        " SÍNTESE E VALIDAÇÃO BLINDADA x86 "
        "(AUDITORIA TOTAL)"
    )

    print(
        "=================================================="
    )

    # --------------------------------------------------------------------------
    # Arquivos
    # --------------------------------------------------------------------------

    validar_arquivos_entrada(
        incluir_ambiente=True
    )

    # --------------------------------------------------------------------------
    # Ambiente
    # --------------------------------------------------------------------------

    ambiente = (
        EmulationEnvironment.from_json(
            CAMINHO_AMBIENTE
        )
    )

    # --------------------------------------------------------------------------
    # API
    # --------------------------------------------------------------------------

    cliente = criar_cliente_groq()

    # --------------------------------------------------------------------------
    # Catálogo
    # --------------------------------------------------------------------------

    (
        candidatos_por_passo,
        mapa_gadgets,
        gadgets_por_id,
    ) = carregar_catalogo(
        CAMINHO_TODOS_BLOCOS
    )

    print(
        f"[*] Gadgets carregados: "
        f"{len(gadgets_por_id)}"
    )

    # --------------------------------------------------------------------------
    # Cadeia alvo
    # --------------------------------------------------------------------------

    cadeia_original = (
        carregar_cadeia_alvo(
            CAMINHO_CADEIA_ALVO
        )
    )

    print(
        f"[*] Passos da cadeia alvo: "
        f"{len(cadeia_original)}"
    )

    # --------------------------------------------------------------------------
    # Postconditions finais
    # --------------------------------------------------------------------------

    postcondicoes = (
        extrair_postconditions(
            cadeia_original
        )
    )

    print(
        "[*] Postconditions finais:"
    )

    for reg, valor in sorted(
        postcondicoes.items()
    ):

        print(
            f"    {reg} == "
            f"0x{valor:08x}"
        )

    # --------------------------------------------------------------------------
    # FASE 1
    # --------------------------------------------------------------------------

    cache = executar_fase1(
        cliente,
        cadeia_original,
        candidatos_por_passo,
        gadgets_por_id,
    )

    # --------------------------------------------------------------------------
    # FASE 2
    # --------------------------------------------------------------------------

    cache_teste = {
        1: [
            {
                "sequencia_gadgets": [
                    {
                        "id": "GTEST_POP_EAX",
                        "address": "0x10004000",
                        "asm": "POP EAX ; RET"
                    }
                ]
            }
        ],
        2: [
            {
                "sequencia_gadgets": [
                    {
                        "id": "GTEST_PUSHAD",
                        "address": "0x10005000",
                        "asm": "PUSHAD ; RET"
                    }
                ]
            }
        ],
    }
    resultado_final = executar_fase2(
        cliente,
        cadeia_original,
        cache_teste,
        mapa_gadgets,
        gadgets_por_id,
        postcondicoes,
        ambiente,
    )

    # --------------------------------------------------------------------------
    # Relatório
    # --------------------------------------------------------------------------

    texto = gerar_relatorio(
        resultado_final,
        ambiente.stack_base,
    )

    print(
        f"\n{texto}"
    )

    salvar_resultado(
        texto
    )


if __name__ == "__main__":
    main()
