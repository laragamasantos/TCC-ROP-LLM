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
from unicorn import Uc, UcError
from unicorn import (
    UC_ARCH_X86,
    UC_MODE_32,
    UC_HOOK_CODE,
    UC_HOOK_MEM_READ,
    UC_HOOK_MEM_WRITE,
    UC_HOOK_MEM_INVALID,
    UC_MEM_READ,
    UC_MEM_WRITE,
    UC_MEM_FETCH,
    UC_PROT_READ,
    UC_PROT_WRITE,
    UC_PROT_EXEC,
)
from unicorn.x86_const import (
    UC_X86_REG_EAX,
    UC_X86_REG_EBX,
    UC_X86_REG_ECX,
    UC_X86_REG_EDX,
    UC_X86_REG_ESI,
    UC_X86_REG_EDI,
    UC_X86_REG_EBP,
    UC_X86_REG_EIP,
    UC_X86_REG_ESP,
)


# ============================================================
# CONFIGURAÇÃO
# ============================================================

MODELO_FASE1 = "openai/gpt-oss-120b"
MODELO_FASE2 = "qwen/qwen3.8-27b"

CAMINHO_TODOS_BLOCOS = Path("candidatos_llm.jsonl")
CAMINHO_CADEIA_ALVO = Path("cadeia_alvo.txt")
CAMINHO_AMBIENTE = Path("ambiente_emulacao.json")

ARQUIVO_SAIDA = "resultado_layout_completo.txt"

MAX_TENTATIVAS_LLM = 5
ESPERA_INICIAL_RETRY = 10
ESPERA_MAX_RETRY = 60
TEMPO_PROTECAO_COTA = 10

MAX_REFLEXION_LOOPS = 0

STACK_BASE = 0x10000000
STACK_SIZE = 0x00100000
STACK_HEADROOM = 0x2000

PAGE_SIZE = 0x1000
MAX_INSTRUCOES_EMULACAO = 500

SENTINEL_ADDRESS = 0xEEEE0000


# ============================================================
# ESTRUTURAS
# ============================================================

@dataclass
class GadgetInfo:
    gadget_id: str
    address: int
    asm: str
    semantic: Dict[str, Any] = field(default_factory=dict)
    control_flow: Dict[str, Any] = field(default_factory=dict)


@dataclass
class TargetStep:
    index: int
    gadget: str
    stack_data: Dict[str, int]
    postconditions: Dict[str, Any]
    requirements: Dict[str, Dict[str, Any]]


class TerminationReason(Enum):
    SUCCESS_SENTINEL = "SUCCESS_SENTINEL"
    POSTCONDITION_SATISFIED = "POSTCONDITION_SATISFIED"
    TIMEOUT_INSTRUCTIONS = "TIMEOUT_INSTRUCTIONS"
    MEM_UNMAPPED_READ = "MEM_UNMAPPED_READ"
    MEM_UNMAPPED_WRITE = "MEM_UNMAPPED_WRITE"
    MEM_UNMAPPED_FETCH = "MEM_UNMAPPED_FETCH"
    EMULATION_ERROR = "EMULATION_ERROR"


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
    esp_after: int
    eip_after: Optional[int]
    asm_context: str
    mem_accesses: List[MemAccess] = field(default_factory=list)


@dataclass
class EmulatorState:
    trace: List[InstructionTrace]
    current_instruction: Optional[InstructionTrace]
    reason: Optional[TerminationReason]
    stack_base: int
    stack_size: int
    stack_map_start: int
    stack_map_end: int
    gadget_map: Dict[int, GadgetInfo]


@dataclass
class EmulationEnvironment:
    initial_registers: Dict[str, int]
    memory: Dict[int, int]
    stack_base: int = STACK_BASE
    stack_size: int = STACK_SIZE
    stack_headroom: int = STACK_HEADROOM


# ============================================================
# UTILITÁRIOS
# ============================================================

def parse_uint32(value: Any) -> int:
    if isinstance(value, bool):
        raise ValueError("boolean não é uint32")

    if isinstance(value, int):
        return value & 0xFFFFFFFF

    if isinstance(value, str):
        texto = value.strip()
        if not texto:
            raise ValueError("valor vazio")
        try:
            if texto.lower().startswith("0x"):
                return int(texto, 16) & 0xFFFFFFFF
            return int(texto, 10) & 0xFFFFFFFF
        except ValueError as exc:
            raise ValueError(f"valor uint32 inválido: {value!r}") from exc

    raise ValueError(f"tipo não suportado para uint32: {type(value).__name__}")


def hex32(value: int) -> str:
    return f"0x{value & 0xFFFFFFFF:08x}"


def normalizar_asm(text: str) -> str:
    text = str(text).strip()
    text = re.sub(r"\s+", " ", text)
    return text


def extrair_json_valido(content: str) -> Any:
    text = content.strip()

    if text.startswith("```"):
        text = re.sub(r"^```(?:json)?\s*", "", text, flags=re.IGNORECASE)
        text = re.sub(r"\s*```$", "", text)

    try:
        return json.loads(text)
    except json.JSONDecodeError:
        pass

    start = text.find("{")
    end = text.rfind("}")

    if start >= 0 and end > start:
        try:
            return json.loads(text[start:end + 1])
        except json.JSONDecodeError:
            pass

    start = text.find("[")
    end = text.rfind("]")

    if start >= 0 and end > start:
        try:
            return json.loads(text[start:end + 1])
        except json.JSONDecodeError:
            pass

    raise ValueError("Não foi possível extrair JSON válido.")


# ============================================================
# AMBIENTE
# ============================================================

def carregar_ambiente(path: Path) -> EmulationEnvironment:
    data = json.loads(path.read_text(encoding="utf-8"))
    raw_registers = data.get("initial_registers", {})
    initial_registers = {
        reg: parse_uint32(raw_registers.get(reg, 0))
        for reg in ("EAX", "EBX", "ECX", "EDX", "ESI", "EDI", "EBP")
    }

    memory = {
        parse_uint32(addr): parse_uint32(value)
        for addr, value in data.get("memory", {}).items()
    }

    return EmulationEnvironment(
        initial_registers=initial_registers,
        memory=memory,
        stack_base=parse_uint32(data.get("stack_base", STACK_BASE)),
        stack_size=parse_uint32(data.get("stack_size", STACK_SIZE)),
        stack_headroom=STACK_HEADROOM,
    )


# ============================================================
# PARSER DA CADEIA ALVO
# ============================================================

def extrair_target_steps(path: Path) -> List[TargetStep]:
    text = path.read_text(encoding="utf-8")
    matches = list(re.finditer(r"(?m)^\[(\d+)\]\s*$", text))

    if not matches:
        raise ValueError("Nenhum passo encontrado em cadeia_alvo.txt.")

    steps = []

    for pos, match in enumerate(matches):
        index = int(match.group(1))
        start = match.end()
        end = matches[pos + 1].start() if pos + 1 < len(matches) else len(text)
        block = text[start:end]

        gadget_match = re.search(
            r"GADGET:\s*\n(.*?)(?=\nSTACK DATA:|\nPOSTCONDITION:|\Z)",
            block,
            flags=re.IGNORECASE | re.DOTALL,
        )
        if not gadget_match:
            raise ValueError(f"Passo {index}: GADGET não encontrado.")
        gadget = normalizar_asm(gadget_match.group(1))

        stack_data = {}
        stack_match = re.search(
            r"STACK DATA:\s*\n(.*?)(?=\nPOSTCONDITION:|\Z)",
            block,
            flags=re.IGNORECASE | re.DOTALL,
        )
        if stack_match:
            for line in stack_match.group(1).splitlines():
                data_match = re.match(r"\s*([A-Za-z0-9_]+)\s*<-\s*(0x[0-9A-Fa-f]+|\d+)\s*$", line)
                if data_match:
                    reg = data_match.group(1).upper()
                    stack_data[reg] = parse_uint32(data_match.group(2))

        postconditions = {}
        post_match = re.search(
            r"POSTCONDITION:\s*\n(.*?)(?=\n\s*\n|\Z)",
            block,
            flags=re.IGNORECASE | re.DOTALL,
        )
        if post_match:
            for line in post_match.group(1).splitlines():
                line = line.strip()
                if not line:
                    continue
                concrete_match = re.fullmatch(r"([A-Za-z0-9_]+)\s*==\s*(0x[0-9A-Fa-f]+|\d+)", line)
                if concrete_match:
                    reg = concrete_match.group(1).upper()
                    postconditions[reg] = parse_uint32(concrete_match.group(2))
                else:
                    key = f"relation_{len(postconditions)}"
                    postconditions[key] = line

        requirements = {}
        for reg, value in stack_data.items():
            requirements[reg] = {
                "expression": "STACK[0]",
                "origin": "STACK",
                "concrete_value": hex32(value),
            }

        steps.append(
            TargetStep(
                index=index,
                gadget=gadget,
                stack_data=stack_data,
                postconditions=postconditions,
                requirements=requirements,
            )
        )

    steps.sort(key=lambda step: step.index)
    return steps


# ============================================================
# CATÁLOGO
# ============================================================

def carregar_catalogo(
    path: Path,
) -> Tuple[Dict[int, List[str]], Dict[str, GadgetInfo], Dict[int, GadgetInfo]]:

    candidates_by_step = {}
    gadget_by_id = {}
    gadget_by_address = {}

    text = path.read_text(encoding="utf-8")
    decoder = json.JSONDecoder()
    pos = 0

    while pos < len(text):
        while pos < len(text) and text[pos].isspace():
            pos += 1
        if pos >= len(text):
            break

        try:
            obj, end = decoder.raw_decode(text, pos)
        except json.JSONDecodeError as exc:
            raise ValueError(f"JSON inválido no catálogo na posição {pos}") from exc

        pos = end

        target = obj.get("target", {})
        candidate = obj.get("candidate", {})

        if "index" not in target:
            continue

        step_index = int(target["index"])
        gadget_id = str(candidate.get("id", "")).strip()

        if not gadget_id:
            continue

        address = parse_uint32(candidate.get("address", 0))
        asm = normalizar_asm(candidate.get("asm", ""))
        semantic = candidate.get("semantic", {})
        control_flow = candidate.get("control_flow", {})

        info = GadgetInfo(
            gadget_id=gadget_id,
            address=address,
            asm=asm,
            semantic=semantic,
            control_flow=control_flow,
        )

        gadget_by_id[gadget_id] = info
        gadget_by_address[address] = info

        candidates_by_step.setdefault(step_index, []).append(
            f"{gadget_id} | {hex32(address)} | {asm}"
        )

    return (candidates_by_step, gadget_by_id, gadget_by_address)


# ============================================================
# LLM
# ============================================================

def executar_chamada_llm(
    client: Groq,
    modelo: str,
    system_prompt: str,
    user_prompt: str,
    max_tokens: int,
) -> Dict[str, Any]:

    ultimo_erro = None
    espera = ESPERA_INICIAL_RETRY

    for tentativa in range(1, MAX_TENTATIVAS_LLM + 1):
        try:
            response = client.chat.completions.create(
                model=modelo,
                messages=[
                    {"role": "system", "content": system_prompt},
                    {"role": "user", "content": user_prompt},
                ],
                temperature=0,
                max_tokens=max_tokens,
                response_format={"type": "json_object"},
            )

            usage = getattr(response, "usage", None)
            if usage:
                print("\n=== CONSUMO DA CHAMADA LLM ===")
                print(f"Prompt tokens: {getattr(usage, 'prompt_tokens', '?')}")
                print(f"Completion tokens: {getattr(usage, 'completion_tokens', '?')}")
                print(f"Total tokens: {getattr(usage, 'total_tokens', '?')}")

            content = response.choices[0].message.content or ""
            print(f"[LLM] Modelo: {modelo}")
            print(f"[LLM] Caracteres de saída: {len(content)}")

            if not content.strip():
                raise ValueError("LLM retornou resposta vazia.")

            return extrair_json_valido(content)

        except RateLimitError as exc:
            ultimo_erro = exc
            text = str(exc).lower()

            if "tokens per day" in text or "tpd" in text:
                raise RuntimeError("Cota diária de tokens atingida.") from exc

            if tentativa >= MAX_TENTATIVAS_LLM:
                break
            print(f"[Erro LLM] Rate limit {tentativa}/{MAX_TENTATIVAS_LLM}; aguardando {espera}s...")
            time.sleep(espera)
            espera = min(espera * 2, ESPERA_MAX_RETRY)

        except Exception as exc:
            ultimo_erro = exc
            if tentativa >= MAX_TENTATIVAS_LLM:
                break
            print(f"[Erro LLM] Tentativa {tentativa}/{MAX_TENTATIVAS_LLM}: {exc}")
            time.sleep(espera)
            espera = min(espera * 2, ESPERA_MAX_RETRY)

    raise RuntimeError(f"Falha na chamada LLM: {ultimo_erro}")


# ============================================================
# FASE 1
# ============================================================

SYSTEM_FASE1 = """
Você é um especialista em análise semântica de gadgets x86 32-bit.

Selecione no máximo 3 sequências de gadgets entre os candidatos
fornecidos que sejam semanticamente equivalentes ao bloco alvo.

Considere:
- registradores escritos e preservados;
- dependências;
- fluxo de dados;
- ESP;
- bytes consumidos/produzidos na pilha;
- POP;
- PUSH;
- PUSHAD/PUSHAL;
- RET;
- RET N;
- leituras e escritas de memória;
- origem e endereço dos acessos;
- EIP;
- fluxo de controle;
- flags;
- efeitos colaterais observáveis.

Uma postcondition isolada não é suficiente.
Não assuma compensação posterior.
Não invente gadgets, IDs, endereços ou assembly.
Use somente candidatos fornecidos.

FORMATO OBRIGATÓRIO DE RESPOSTA (JSON):
{
  "opcoes_equivalentes": [
    {
      "sequencia_gadgets": [
        { "id": "G0010034" }
      ],
      "explicacao": "Breve justificativa"
    }
  ]
}

Se não houver equivalente, retorne:
{
  "opcoes_equivalentes": []
}
"""


def normalizar_opcoes_fase1(
    raw: Any,
    step_index: int,
    candidatos_texto: List[str],
    gadget_by_id: Dict[str, GadgetInfo],
) -> List[Dict[str, Any]]:

    if not isinstance(raw, dict):
        return []

    opcoes = raw.get("opcoes_equivalentes", [])
    if not isinstance(opcoes, list):
        return []

    ids_permitidos = set()
    for line in candidatos_texto:
        gadget_id = line.split("|", 1)[0].strip()
        ids_permitidos.add(gadget_id)

    result = []
    for opcao in opcoes[:3]:
        if not isinstance(opcao, dict):
            continue

        seq = opcao.get("sequencia_gadgets", [])
        if not isinstance(seq, list) or not seq:
            continue

        normalized = []
        valido = True
        for item in seq:
            if not isinstance(item, dict):
                valido = False
                break

            gadget_id = str(item.get("id", "")).strip()
            if gadget_id not in ids_permitidos:
                valido = False
                break

            info = gadget_by_id.get(gadget_id)
            if info is None:
                valido = False
                break

            normalized.append({
                "id": info.gadget_id,
                "address": hex32(info.address),
                "asm": info.asm,
            })

        if valido and normalized:
            result.append({
                "sequencia_gadgets": normalized,
                "explicacao": str(opcao.get("explicacao", "")),
            })

    return result


def executar_fase1(
    client: Groq,
    steps: List[TargetStep],
    candidates_by_step: Dict[int, List[str]],
    gadget_by_id: Dict[str, GadgetInfo],
) -> Dict[int, List[Dict[str, Any]]]:

    cache_blocos = {}

    for pos, step in enumerate(steps, start=1):
        candidatos = candidates_by_step.get(step.index, [])
        print(f"\nPasso [{pos}/{len(steps)}]: {step.gadget}")

        if not candidatos:
            cache_blocos[step.index] = []
            print("  Nenhum candidato.")
            continue

        user_prompt = f"""
BLOCO ALVO — PASSO {step.index}

GADGET:
{step.gadget}

STACK DATA:
{json.dumps(step.stack_data, indent=2, ensure_ascii=False)}

POSTCONDITIONS:
{json.dumps(step.postconditions, indent=2, ensure_ascii=False)}

CANDIDATOS:
{chr(10).join(candidatos)}

Retorne somente JSON.
"""

        raw = executar_chamada_llm(
            client=client,
            modelo=MODELO_FASE1,
            system_prompt=SYSTEM_FASE1,
            user_prompt=user_prompt,
            max_tokens=1800,
        )

        normalized = normalizar_opcoes_fase1(
            raw=raw,
            step_index=step.index,
            candidatos_texto=candidatos,
            gadget_by_id=gadget_by_id,
        )

        cache_blocos[step.index] = normalized
        print(f"Passo [{pos}/{len(steps)}]: {len(normalized)} opções válidas após normalização.")

        if pos < len(steps):
            time.sleep(TEMPO_PROTECAO_COTA)

    return cache_blocos


# ============================================================
# REPRESENTAÇÃO COMPACTA — NOVA
# ============================================================

def gerar_assinatura_semantica(info: GadgetInfo) -> str:
    """
    Constrói a representação compacta baseada ESTRITAMENTE no JSON (Fase 1),
    sem fazer parsing de string assembly. Isso garante fidelidade semântica 
    e economia extrema de tokens.
    """
    parts = []
    
    # 1. Mapeamento de fluxo de dados (Value Flow)
    flow = info.semantic.get("value_flow_structured", {})
    for reg, expr in flow.items():
        if isinstance(expr, list) and len(expr) == 2 and expr[0] == "STACK":
            parts.append(f"{reg}<-S[{expr[1]}]")
        elif isinstance(expr, str):
            parts.append(f"{reg}<-{expr}")
            
    # 2. Flags para comportamentos complexos / side-effects
    if info.semantic.get("memory_write", False):
        parts.append("MEM_W")
    if info.semantic.get("xchg_count", 0) > 0:
        parts.append("XCHG")
    if info.semantic.get("pushad_count", 0) > 0:
        parts.append("PUSHAD")
    if info.semantic.get("unknown_instructions", []):
        parts.append("UNK_INS")

    # 3. Controle de Fluxo (Terminator)
    terminator = info.control_flow.get("terminator", "UNKNOWN")
    ret_imm = info.control_flow.get("ret_immediate", 0)
    
    if terminator == "RET":
        parts.append(f"RET:{ret_imm}")
    elif terminator in ("JMP", "CALL"):
        eip_src = info.control_flow.get("eip_expression_structured", [])
        if eip_src and isinstance(eip_src, list) and eip_src[0] == "STACK":
            parts.append(f"{terminator}<-S[{eip_src[1]}]")
        else:
            parts.append(f"{terminator}<-{info.control_flow.get('eip_source', '?')}")
    else:
        parts.append(terminator)
        
    # 4. Stack Delta (tamanho total do frame do gadget)
    delta = info.semantic.get("stack_delta", 0)
    parts.append(f"Δ{delta}")
    
    return ";".join(parts)


# ============================================================
# REQUISITOS CONCRETOS
# ============================================================

def extrair_requisitos_concretos(step: TargetStep) -> Dict[str, int]:
    requisitos = {}
    for reg, value in step.stack_data.items():
        requisitos[reg.upper()] = value

    for reg, req in step.requirements.items():
        reg = reg.upper()
        if reg in requisitos:
            continue
        if not isinstance(req, dict):
            continue
        concrete = req.get("concrete_value")
        if concrete is None:
            continue
        try:
            requisitos[reg] = parse_uint32(concrete)
        except ValueError:
            pass

    return requisitos


# ============================================================
# CONTEXTO COMPACTO DA FASE 2
# ============================================================

def construir_contexto_compacto(
    steps: List[TargetStep],
    cache_blocos: Dict[int, List[Dict[str, Any]]],
    gadget_by_id: Dict[str, GadgetInfo],
) -> str:
    
    linhas = []

    for step in steps:
        linhas.append(f"STEP {step.index}")
        requisitos = extrair_requisitos_concretos(step)

        if requisitos:
            req_text = ";".join(f"{reg}={hex32(value)}" for reg, value in requisitos.items())
            linhas.append(f"REQ:{req_text}")
        else:
            linhas.append("REQ:-")

        options = cache_blocos.get(step.index, [])

        if not options:
            linhas.append("OPT:-")
        else:
            for option_index, option in enumerate(options):
                gadgets = []
                for position, gadget in enumerate(option.get("sequencia_gadgets", [])):
                    
                    info = gadget_by_id.get(gadget["id"])
                    if info:
                        signature = gerar_assinatura_semantica(info)
                    else:
                        signature = "UNK"
                        
                    gadgets.append(f"{position}:{gadget['id']}[{signature}]")

                linhas.append(f"OPT{option_index}:" + ",".join(gadgets))
        linhas.append("")

    return "\n".join(linhas)


# ============================================================
# SELEÇÕES
# ============================================================

def extrair_selecoes_compactas(raw: Any) -> List[int]:
    if not isinstance(raw, dict):
        raise ValueError("Resposta da Fase 2 não é objeto.")
    selections = raw.get("s")
    if not isinstance(selections, list):
        raise ValueError("'s' não é lista.")

    result = []
    for value in selections:
        if isinstance(value, bool) or not isinstance(value, int):
            raise ValueError("Cada valor de 's' deve ser inteiro.")
        if value < 0:
            raise ValueError("Índice negativo em 's'.")
        result.append(value)
    return result


def validar_selecoes_compactas(
    selections: List[int],
    steps: List[TargetStep],
    cache_blocos: Dict[int, List[Dict[str, Any]]],
) -> Dict[int, List[Dict[str, Any]]]:

    if len(selections) != len(steps):
        raise ValueError(f"'s' possui {len(selections)} elementos, mas existem {len(steps)} passos.")

    selected_options = {}
    for step, option_index in zip(steps, selections):
        options = cache_blocos.get(step.index, [])
        if not options:
            raise ValueError(f"Passo {step.index}: não há opções válidas.")
        if option_index < 0 or option_index >= len(options):
            raise ValueError(f"Passo {step.index}: opção {option_index} inexistente.")

        selected_options[step.index] = options[option_index]["sequencia_gadgets"]

    return selected_options


# ============================================================
# DECODIFICAÇÃO DO LAYOUT
# ============================================================

def decodificar_layout_compacto(
    raw_layout: Any,
    selected_options: Dict[int, List[Dict[str, Any]]],
    gadget_by_id: Dict[str, GadgetInfo],
) -> Tuple[List[Dict[str, Any]], List[str]]:

    errors = []
    layout = []

    if not isinstance(raw_layout, list):
        return ([], ["'l' não é uma lista."])

    for slot, item in enumerate(raw_layout):
        if not isinstance(item, list) or not item:
            errors.append(f"Slot {slot}: item vazio/inválido.")
            continue

        tipo = item[0]

        if tipo == "G":
            if len(item) != 3:
                errors.append(f"Slot {slot}: G deve ser [G, passo, posição].")
                continue
            try:
                step_index, position = int(item[1]), int(item[2])
            except (ValueError, TypeError):
                errors.append(f"Slot {slot}: passo/posição inválidos.")
                continue

            seq = selected_options.get(step_index)
            if seq is None:
                errors.append(f"Slot {slot}: passo {step_index} não existe.")
                continue
            if position < 0 or position >= len(seq):
                errors.append(f"Slot {slot}: posição {position} inválida para o passo {step_index}.")
                continue

            gadget_id = seq[position]["id"]
            info = gadget_by_id.get(gadget_id)

            if info is None:
                errors.append(f"Slot {slot}: gadget {gadget_id} não existe no catálogo.")
                continue

            layout.append({
                "slot": slot,
                "passo_origem": step_index,
                "posicao_origem": position,
                "type": "GADGET_ADDR",
                "gadget_id": info.gadget_id,
                "address": info.address,
                "valor_hex": hex32(info.address),
                "asm": info.asm,
            })
            continue

        if tipo in ("D", "P"):
            if len(item) != 2:
                errors.append(f"Slot {slot}: {tipo} deve possuir 2 campos.")
                continue
            try:
                value = parse_uint32(item[1])
            except ValueError as exc:
                errors.append(f"Slot {slot}: {exc}")
                continue

            layout.append({
                "slot": slot,
                "passo_origem": None,
                "posicao_origem": None,
                "type": "STACK_DATA" if tipo == "D" else "PADDING_DUMMY",
                "gadget_id": None,
                "address": None,
                "valor_hex": hex32(value),
                "asm": None,
            })
            continue

        errors.append(f"Slot {slot}: tipo desconhecido {tipo!r}.")

    return (layout, errors)


def normalizar_resposta_fase2_compacta(
    raw: Any,
    steps: List[TargetStep],
    cache_blocos: Dict[int, List[Dict[str, Any]]],
    gadget_by_id: Dict[str, GadgetInfo],
) -> Tuple[List[int], Dict[int, List[Dict[str, Any]]], List[Dict[str, Any]], List[str]]:

    errors = []
    selections = extrair_selecoes_compactas(raw)

    try:
        selected_options = validar_selecoes_compactas(selections, steps, cache_blocos)
    except ValueError as exc:
        errors.append(str(exc))
        return (selections, {}, [], errors)

    layout, layout_errors = decodificar_layout_compacto(raw.get("l"), selected_options, gadget_by_id)
    errors.extend(layout_errors)

    if not layout:
        errors.append("Layout vazio.")
    elif layout[0]["type"] != "GADGET_ADDR":
        errors.append("O primeiro item de 'l' deve ser GADGET_ADDR.")

    return (selections, selected_options, layout, errors)


# ============================================================
# VALIDAÇÃO DA SEQUÊNCIA
# ============================================================

def validar_integridade_sequencias(
    steps: List[TargetStep],
    selections: List[int],
    cache_blocos: Dict[int, List[Dict[str, Any]]],
    layout: List[Dict[str, Any]],
) -> List[str]:

    errors = []
    if len(selections) != len(steps):
        errors.append("Quantidade de seleções incompatível.")
        return errors

    for step, option_index in zip(steps, selections):
        options = cache_blocos.get(step.index, [])
        if option_index < 0 or option_index >= len(options):
            continue

        expected = [gadget["id"] for gadget in options[option_index]["sequencia_gadgets"]]
        actual = [
            item["gadget_id"] for item in layout
            if item["type"] == "GADGET_ADDR" and item["passo_origem"] == step.index
        ]

        if actual != expected:
            errors.append(f"Passo {step.index}: gadgets no layout {actual} diferem da sequência selecionada {expected}.")

    return errors


# ============================================================
# VALIDAÇÃO MECÂNICA SEMÂNTICA DOS D CONCRETOS (NOVA)
# ============================================================

def encontrar_item_por_slot(layout: List[Dict[str, Any]]) -> Dict[int, Dict[str, Any]]:
    return {item["slot"]: item for item in layout}


def validar_fluxo_semantico_dados_concretos(
    steps: List[TargetStep],
    selections: List[int],
    cache_blocos: Dict[int, List[Dict[str, Any]]],
    layout: List[Dict[str, Any]],
    gadget_by_id: Dict[str, GadgetInfo],
) -> List[str]:
    """
    Usa o JSON semântico ('value_flow_structured') para impor que
    os requisitos do passo foram alocados nos slots físicos corretos.
    Rejeita a resposta da LLM se os 'D' fornecidos descumprirem as restrições físicas.
    """
    errors = []
    by_slot = encontrar_item_por_slot(layout)

    for step, option_index in zip(steps, selections):
        options = cache_blocos.get(step.index, [])
        if option_index < 0 or option_index >= len(options):
            continue

        sequence = options[option_index]["sequencia_gadgets"]
        physical_gadgets = [
            item for item in layout
            if item["type"] == "GADGET_ADDR" and item["passo_origem"] == step.index
        ]

        for position, gadget in enumerate(sequence):
            matching = [item for item in physical_gadgets if item["posicao_origem"] == position]
            if not matching:
                continue

            gadget_item = matching[0]
            info = gadget_by_id.get(gadget_item["gadget_id"])
            if not info:
                continue

            flow = info.semantic.get("value_flow_structured", {})

            for req_reg, req_val in step.stack_data.items():
                if req_reg in flow:
                    expr = flow[req_reg]
                    if isinstance(expr, list) and len(expr) == 2 and expr[0] == "STACK":
                        slot_offset = expr[1]
                        # slot do gadget + 1 + offset lógico apontado na semântica
                        data_slot = gadget_item["slot"] + 1 + slot_offset
                        data_item = by_slot.get(data_slot)

                        if data_item is None:
                            errors.append(
                                f"Passo {step.index}: {info.gadget_id} exige {req_reg} "
                                f"do Slot {data_slot} (S[{slot_offset}]), mas o layout é muito curto."
                            )
                            continue

                        if data_item["type"] == "PADDING_DUMMY":
                            errors.append(
                                f"Passo {step.index}: {info.gadget_id} aloca {req_reg} de S[{slot_offset}], "
                                f"que exige valor {hex32(req_val)}. O slot {data_slot} não pode ser PADDING (P)."
                            )
                            continue

                        if data_item["type"] != "STACK_DATA":
                            errors.append(
                                f"Passo {step.index}: {info.gadget_id} exige STACK_DATA em S[{slot_offset}], "
                                f"mas há um {data_item['type']} no slot físico {data_slot}."
                            )
                            continue

                        actual_val = parse_uint32(data_item["valor_hex"])
                        if actual_val != req_val:
                            errors.append(
                                f"Passo {step.index}: A semântica de {info.gadget_id} extrai {req_reg} "
                                f"de S[{slot_offset}]. O requisito é {hex32(req_val)}, mas a LLM alocou "
                                f"{hex32(actual_val)} no slot físico correspondente ({data_slot})."
                            )

    return errors


def validar_d_sem_justificativa(
    layout: List[Dict[str, Any]],
    gadget_by_id: Dict[str, GadgetInfo],
) -> List[str]:
    """
    Substitui a análise regex de ASM. Utiliza a informação de `stack_delta`
    da Fase 1 para descobrir se um D está fora do alcance lógico do gadget anterior.
    """
    errors = []
    by_slot = encontrar_item_por_slot(layout)
    ultimo_gadget_slot = -1
    ultimo_gadget_info = None

    for slot in sorted(by_slot.keys()):
        item = by_slot[slot]

        if item["type"] == "GADGET_ADDR":
            ultimo_gadget_slot = slot
            ultimo_gadget_info = gadget_by_id.get(item["gadget_id"])
            continue

        if item["type"] == "STACK_DATA" and ultimo_gadget_info:
            delta_bytes = ultimo_gadget_info.semantic.get("stack_delta", 0)
            delta_slots = delta_bytes // 4
            
            # Se a LLM aloca um dado físico alem do alcance do frame consumido pelo gadget,
            # ele fica solto e é uma anomalia (ou deveria ser Padding se fosse lixo da pilha)
            limite_consumo = ultimo_gadget_slot + 1 + delta_slots
            
            if slot >= limite_consumo:
                errors.append(
                    f"Slot {slot}: STACK_DATA {item['valor_hex']} está solto. "
                    f"O gadget {ultimo_gadget_info.gadget_id} (Slot {ultimo_gadget_slot}) "
                    f"consome apenas até o slot físico {limite_consumo - 1} (Δ{delta_bytes})."
                )

    return errors


# ============================================================
# ASSEMBLY
# ============================================================

def compilar_assembly(asm: str) -> bytes:
    texto = asm.strip()
    texto = re.sub(r"\bDWORD PTR DS:", "DWORD PTR ", texto, flags=re.IGNORECASE)
    texto = texto.replace(";", "\n")

    ks = keystone.Ks(keystone.KS_ARCH_X86, keystone.KS_MODE_32)
    encoding, _ = ks.asm(texto)

    if not encoding:
        raise ValueError(f"Keystone não gerou bytes para: {asm}")

    return bytes(encoding)


def mapear_pagina_se_necessario(
    mu: Uc, paginas_mapeadas: Set[int], address: int, permissions: int
) -> None:
    page = address & ~(PAGE_SIZE - 1)
    if page in paginas_mapeadas:
        return
    mu.mem_map(page, PAGE_SIZE, permissions)
    paginas_mapeadas.add(page)


def mapear_stack(mu: Uc, env: EmulationEnvironment) -> Tuple[int, int]:
    map_start = (env.stack_base - env.stack_headroom) & ~(PAGE_SIZE - 1)
    map_end = (env.stack_base + env.stack_size + PAGE_SIZE - 1) & ~(PAGE_SIZE - 1)
    map_size = map_end - map_start

    if map_size <= 0:
        raise ValueError("Tamanho de stack inválido.")

    mu.mem_map(map_start, map_size, UC_PROT_READ | UC_PROT_WRITE)
    return (map_start, map_end)


# ============================================================
# ESTADO FINAL
# ============================================================

def registrar_estado_final(mu: Uc) -> Dict[str, int]:
    state = {}
    registers = {
        "EAX": UC_X86_REG_EAX,
        "EBX": UC_X86_REG_EBX,
        "ECX": UC_X86_REG_ECX,
        "EDX": UC_X86_REG_EDX,
        "ESI": UC_X86_REG_ESI,
        "EDI": UC_X86_REG_EDI,
        "EBP": UC_X86_REG_EBP,
    }

    for reg, const in registers.items():
        state[reg] = mu.reg_read(const) & 0xFFFFFFFF

    state["EIP"] = mu.reg_read(UC_X86_REG_EIP) & 0xFFFFFFFF
    state["ESP"] = mu.reg_read(UC_X86_REG_ESP) & 0xFFFFFFFF
    return state


# ============================================================
# POSTCONDITIONS
# ============================================================

def validar_postconditions_finais(
    final_state: Dict[str, int], steps: List[TargetStep]
) -> List[str]:
    errors = []
    expected = {}

    for step in steps:
        for key, value in step.postconditions.items():
            if key in ("EAX", "EBX", "ECX", "EDX", "ESI", "EDI", "EBP") and isinstance(value, int):
                expected[key] = value

    for reg, expected_value in expected.items():
        actual_value = final_state.get(reg)
        if actual_value is None:
            errors.append(f"{reg}: estado final indisponível.")
            continue
        if actual_value != expected_value:
            errors.append(f"{reg}: Esperado {hex32(expected_value)}, obtido {hex32(actual_value)}.")

    return errors


# ============================================================
# EMULAÇÃO UNICORN
# ============================================================

def emular_layout(
    layout: List[Dict[str, Any]],
    gadget_by_id: Dict[str, GadgetInfo],
    env: EmulationEnvironment,
    steps: List[TargetStep],
) -> Tuple[EmulatorState, Dict[str, int], List[str], bool]:

    errors = []
    trace = []
    current_instruction = None
    reason = None

    mu = Uc(UC_ARCH_X86, UC_MODE_32)
    paginas_mapeadas = set()

    mu.mem_map(SENTINEL_ADDRESS, PAGE_SIZE, UC_PROT_READ | UC_PROT_EXEC)
    paginas_mapeadas.add(SENTINEL_ADDRESS)

    stack_map_start, stack_map_end = mapear_stack(mu, env)

    for reg, const in {
        "EAX": UC_X86_REG_EAX,
        "EBX": UC_X86_REG_EBX,
        "ECX": UC_X86_REG_ECX,
        "EDX": UC_X86_REG_EDX,
        "ESI": UC_X86_REG_ESI,
        "EDI": UC_X86_REG_EDI,
        "EBP": UC_X86_REG_EBP,
    }.items():
        mu.reg_write(const, env.initial_registers.get(reg, 0))

    for addr, value in env.memory.items():
        mapear_pagina_se_necessario(mu, paginas_mapeadas, addr, UC_PROT_READ | UC_PROT_WRITE)
        mu.mem_write(addr, struct.pack("<I", value & 0xFFFFFFFF))

    compiled = {}
    gadget_map = {}

    for info in gadget_by_id.values():
        try:
            code = compilar_assembly(info.asm)
        except Exception as exc:
            errors.append(f"{info.gadget_id}: erro no assembly: {exc}")
            continue

        compiled[info.address] = code
        gadget_map[info.address] = info

        start_page = info.address & ~(PAGE_SIZE - 1)
        end_address = info.address + len(code) - 1
        end_page = end_address & ~(PAGE_SIZE - 1)
        
        page = start_page
        while page <= end_page:
            mapear_pagina_se_necessario(mu, paginas_mapeadas, page, UC_PROT_READ | UC_PROT_EXEC)
            page += PAGE_SIZE

        mu.mem_write(info.address, code)

    if errors:
        final_state = registrar_estado_final(mu)
        return (
            EmulatorState(
                trace=trace,
                current_instruction=None,
                reason=TerminationReason.EMULATION_ERROR,
                stack_base=env.stack_base,
                stack_size=env.stack_size,
                stack_map_start=stack_map_start,
                stack_map_end=stack_map_end,
                gadget_map=gadget_map,
            ),
            final_state,
            errors,
            False,
        )

    raw_stack = bytearray()
    for item in layout:
        value = parse_uint32(item["valor_hex"])
        raw_stack.extend(struct.pack("<I", value))

    raw_stack.extend(struct.pack("<I", SENTINEL_ADDRESS))

    if len(raw_stack) > env.stack_size:
        errors.append("Layout maior que stack_size.")
        final_state = registrar_estado_final(mu)
        return (
            EmulatorState(
                trace=trace,
                current_instruction=None,
                reason=TerminationReason.EMULATION_ERROR,
                stack_base=env.stack_base,
                stack_size=env.stack_size,
                stack_map_start=stack_map_start,
                stack_map_end=stack_map_end,
                gadget_map=gadget_map,
            ),
            final_state,
            errors,
            False,
        )

    mu.mem_write(env.stack_base, bytes(raw_stack))

    primeiro_gadget = parse_uint32(layout[0]["valor_hex"])
    mu.reg_write(UC_X86_REG_ESP, (env.stack_base + 4) & 0xFFFFFFFF)

    instruction_counter = {"value": 0}

    def encontrar_asm(address: int) -> str:
        info = gadget_map.get(address)
        if info is not None:
            return info.asm
        for base, info in gadget_map.items():
            code = compiled.get(base, b"")
            if base <= address < base + len(code):
                return "offset interno / instrução intermediária"
        return "?"

    def hook_code(uc, address, size, user_data):
        nonlocal current_instruction
        if current_instruction is not None:
            current_instruction.eip_after = address & 0xFFFFFFFF
            current_instruction.esp_after = uc.reg_read(UC_X86_REG_ESP) & 0xFFFFFFFF
            trace.append(current_instruction)

        current_instruction = InstructionTrace(
            step_index=instruction_counter["value"],
            eip=address & 0xFFFFFFFF,
            esp_before=uc.reg_read(UC_X86_REG_ESP) & 0xFFFFFFFF,
            esp_after=uc.reg_read(UC_X86_REG_ESP) & 0xFFFFFFFF,
            eip_after=None,
            asm_context=encontrar_asm(address),
        )
        instruction_counter["value"] += 1

    def hook_mem(uc, access, address, size, value, user_data):
        if current_instruction is None:
            return
        is_write = (access == UC_MEM_WRITE)
        if access in (UC_MEM_READ, UC_MEM_FETCH):
            try:
                raw = uc.mem_read(address, size)
                actual_value = int.from_bytes(raw, "little")
            except Exception:
                actual_value = 0
        else:
            actual_value = value & 0xFFFFFFFF

        is_stack = (stack_map_start <= address < stack_map_end)
        current_instruction.mem_accesses.append(
            MemAccess(
                is_write=is_write,
                address=address & 0xFFFFFFFF,
                size=size,
                value=actual_value & 0xFFFFFFFF,
                is_stack=is_stack,
            )
        )

    def hook_mem_invalid(uc, access, address, size, value, user_data):
        nonlocal reason
        if access == UC_MEM_FETCH:
            reason = TerminationReason.MEM_UNMAPPED_FETCH
        elif access == UC_MEM_READ:
            reason = TerminationReason.MEM_UNMAPPED_READ
        elif access == UC_MEM_WRITE:
            reason = TerminationReason.MEM_UNMAPPED_WRITE
        else:
            reason = TerminationReason.EMULATION_ERROR
        return False

    mu.hook_add(UC_HOOK_CODE, hook_code)
    mu.hook_add(UC_HOOK_MEM_READ | UC_HOOK_MEM_WRITE, hook_mem)
    mu.hook_add(UC_HOOK_MEM_INVALID, hook_mem_invalid)

    try:
        mu.emu_start(primeiro_gadget, SENTINEL_ADDRESS, count=MAX_INSTRUCOES_EMULACAO)
    except UcError as exc:
        errors.append(f"Exceção nativa: {exc}")

    if current_instruction is not None:
        current_instruction.esp_after = mu.reg_read(UC_X86_REG_ESP) & 0xFFFFFFFF
        trace.append(current_instruction)

    final_state = registrar_estado_final(mu)

    if reason is None:
        if final_state["EIP"] == SENTINEL_ADDRESS:
            reason = TerminationReason.SUCCESS_SENTINEL
        else:
            reason = TerminationReason.TIMEOUT_INSTRUCTIONS

    errors.extend(validar_postconditions_finais(final_state, steps))
    success = reason == TerminationReason.SUCCESS_SENTINEL and not errors

    return (
        EmulatorState(
            trace=trace,
            current_instruction=current_instruction,
            reason=reason,
            stack_base=env.stack_base,
            stack_size=env.stack_size,
            stack_map_start=stack_map_start,
            stack_map_end=stack_map_end,
            gadget_map=gadget_map,
        ),
        final_state,
        errors,
        success,
    )


# ============================================================
# AUDITORIA DA PILHA
# ============================================================

def auditar_consumo_stack(
    layout: List[Dict[str, Any]],
    emu_state: EmulatorState,
) -> Tuple[Dict[int, Dict[str, Any]], List[str]]:

    audit = {}
    errors = []

    for item in layout:
        slot = item["slot"]
        physical_address = emu_state.stack_base + slot * 4

        entry = {"status": "NOT REACHED", "details": ""}

        if slot == 0:
            entry["status"] = "START_EIP"
            entry["details"] = "Harness Boot"
            audit[slot] = entry
            continue

        accesses = []
        for trace in emu_state.trace:
            for mem in trace.mem_accesses:
                if mem.is_stack and mem.address == physical_address and mem.size == 4:
                    accesses.append((trace, mem))

        if accesses:
            trace, mem = accesses[0]
            if mem.is_write:
                entry["status"] = "STACK_WRITE"
                entry["details"] = f"write via EIP {hex32(trace.eip)}"
            else:
                if trace.eip_after is not None and trace.eip_after == mem.value:
                    entry["status"] = "CONTROL_FLOW_TARGET"
                    entry["details"] = f"via EIP: {hex32(trace.eip)}"
                else:
                    entry["status"] = "DATA_READ"
                    entry["details"] = f"via EIP: {hex32(trace.eip)}"
        else:
            bypassed = False
            for trace in emu_state.trace:
                lo = min(trace.esp_before, trace.esp_after)
                hi = max(trace.esp_before, trace.esp_after)
                if lo <= physical_address < hi:
                    bypassed = True
                    break
            if bypassed:
                entry["status"] = "BYPASSED"
                entry["details"] = "ESP atravessou a região do slot."
            else:
                entry["status"] = "NOT REACHED"
                entry["details"] = "CPU nunca acessou este slot."

        audit[slot] = entry

        if item["type"] != "PADDING_DUMMY" and entry["status"] == "NOT REACHED":
            errors.append(
                f"FALHA LÓGICA: Slot {slot} declarado {item['type']}, "
                f"mas a CPU nunca alcançou esse endereço."
            )

    return (audit, errors)


# ============================================================
# PROMPT DA FASE 2
# ============================================================

SYSTEM_FASE2 = """
Você é responsável por sintetizar uma cadeia ROP x86 32-bit.

Você deve:
1. selecionar exatamente uma opção por STEP usando `s`;
2. construir a ordem física completa da pilha usando `l`.

Formatos permitidos em `l`:
["G", passo, posição] -> Endereço de um gadget
["D", "0x..."]        -> Dados concretos para registradores
["P", "0x..."]        -> Padding (lixo na pilha)

A representação semântica mostra:
- REG<-S[0]   : O registrador recebe o valor do slot físico imediatamente após o gadget.
- Δ8          : Stack Delta (quantos bytes a pilha se move).

REGRAS CRÍTICAS DE LAYOUT ROP:
1. O endereço do próximo gadget ("G") DEVE ser colocado exatamente no slot onde a instrução RET do gadget atual vai ler.
2. Na prática, isso significa que o próximo "G" entra IMEDIATAMENTE após os "D" consumidos pelo gadget atual.
3. NUNCA insira um "P" (Padding) aleatório entre o "D" e o próximo "G". Se você colocar um "P" (ex: 0x00000000) onde o RET espera o próximo endereço, a CPU executará 0x0 e a cadeia falhará (Segmentation Fault).
4. Preserve a ordem lógica e cumpra todos os requisitos de REQ.

Retorne somente JSON. Formato:
{
  "s": [0, 0, ...],
  "l": [
    ["G", 1, 0],
    ["D", "0x..."],
    ["G", 2, 0]
  ]
}
"""

def construir_prompt_fase2(contexto_compacto: str) -> str:
    return f"""
CONTEXTO COMPACTO:

{contexto_compacto}

REGRAS DE CONSTRUÇÃO DO LAYOUT:

Exemplo de lógica:
STEP 1
REQ:ECX=0x5d511358
OPT0:0:G0004914[ECX<-S[0];RET:0;Δ8]

Layout CORRETO:
["G", 1, 0]           <-- Endereço do gadget
["D", "0x5d511358"]   <-- S[0] consumido pelo POP ECX
["G", 2, 0]           <-- O próximo G entra EXATAMENTE aqui, lido pelo RET.

Layout ERRADO (NÃO FAÇA ISSO):
["G", 1, 0]
["D", "0x5d511358"]
["P", "0x00000000"]   <-- ERRO FATAL: O RET vai ler isso e a CPU vai travar!
["G", 2, 0]

- Use "P" APENAS se o gadget possuir um RET N (ex: RET:4) ou ADD_ESP exigindo que o hardware pule slots reais. Para um RET normal (RET:0), empilhe o próximo G imediatamente.
- Não reutilize valores de um STEP em outro.
- Não explique a resposta. Retorne somente o JSON.
"""


# ============================================================
# FASE 2
# ============================================================

def executar_fase2(
    client: Groq,
    steps: List[TargetStep],
    cache_blocos: Dict[int, List[Dict[str, Any]]],
    gadget_by_id: Dict[str, GadgetInfo],
    env: EmulationEnvironment,
) -> Dict[str, Any]:

    print("\n--- FASE 2: SÍNTESE DA PILHA COM EMULAÇÃO UNICORN ---")
    contexto_compacto = construir_contexto_compacto(steps, cache_blocos, gadget_by_id)

    print("\n=== CONTEXTO COMPACTO DA FASE 2 ===")
    print(contexto_compacto)

    base_prompt = construir_prompt_fase2(contexto_compacto)
    ultima_resposta = None
    ultima_layout = []
    ultima_audit = {}
    ultima_emu = None
    ultimo_estado = {}
    erros_finais = []
    total_rodadas = 1 + MAX_REFLEXION_LOOPS

    for rodada in range(total_rodadas):
        if rodada == 0:
            prompt_rodada = base_prompt
        else:
            prompt_rodada = (
                base_prompt
                + "\n\nFEEDBACK DA RODADA ANTERIOR:\n"
                + "\n".join(f"- {error}" for error in erros_finais)
            )

        print(f"\n[LLM] Prompt em caracteres: {len(prompt_rodada)}")

        raw = executar_chamada_llm(
            client=client,
            modelo=MODELO_FASE2,
            system_prompt=SYSTEM_FASE2,
            user_prompt=prompt_rodada,
            max_tokens=900,
        )

        ultima_resposta = raw

        print("\n=== RESPOSTA BRUTA DA FASE 2 ===")
        print(json.dumps(raw, indent=2, ensure_ascii=False))

        # ----------------------------------------------------
        # NORMALIZAÇÃO
        # ----------------------------------------------------
        try:
            (
                selections,
                selected_options,
                layout,
                normalize_errors,
            ) = normalizar_resposta_fase2_compacta(raw, steps, cache_blocos, gadget_by_id)
        except Exception as exc:
            selections = []
            selected_options = {}
            layout = []
            normalize_errors = [str(exc)]

        errors = list(normalize_errors)

        # ----------------------------------------------------
        # VALIDAÇÃO 1: Integridade das sequências
        # ----------------------------------------------------
        if not errors:
            errors.extend(
                validar_integridade_sequencias(steps, selections, cache_blocos, layout)
            )

        # ----------------------------------------------------
        # VALIDAÇÃO 2: Semântica rígida via JSON
        # (Substitui análise Regex de POP)
        # ----------------------------------------------------
        if not errors:
            errors.extend(
                validar_fluxo_semantico_dados_concretos(steps, selections, cache_blocos, layout, gadget_by_id)
            )

        # ----------------------------------------------------
        # VALIDAÇÃO 3: D solto/anômalo via 'stack_delta'
        # ----------------------------------------------------
        if not errors:
            errors.extend(
                validar_d_sem_justificativa(layout, gadget_by_id)
            )

        # ----------------------------------------------------
        # FALHA ANTES DO UNICORN
        # ----------------------------------------------------
        if errors:
            erros_finais = errors
            ultima_layout = layout
            print("\n[!] Falhas ANTES da emulação:")
            for error in errors:
                print(f"    - {error}")
            if rodada + 1 < total_rodadas:
                continue
            break

        # ----------------------------------------------------
        # UNICORN
        # ----------------------------------------------------
        (
            emu_state,
            final_state,
            emu_errors,
            emu_success,
        ) = emular_layout(layout=layout, gadget_by_id=gadget_by_id, env=env, steps=steps)

        ultima_emu = emu_state
        ultima_layout = layout
        ultimo_estado = final_state

        # ----------------------------------------------------
        # AUDITORIA
        # ----------------------------------------------------
        audit, audit_errors = auditar_consumo_stack(layout, emu_state)
        ultima_audit = audit

        errors = list(emu_errors) + list(audit_errors)

        if errors:
            print("\n[!] Divergências/Falhas na Execução:")
            for error in errors:
                print(f"    - {error}")

        if emu_success and not errors:
            return {
                "success": True,
                "selections": selections,
                "layout": layout,
                "raw": raw,
                "emu_state": emu_state,
                "final_state": final_state,
                "audit": audit,
                "errors": [],
            }

        erros_finais = errors
        if rodada + 1 < total_rodadas:
            continue
        break

    return {
        "success": False,
        "selections": (
            ultima_resposta.get("s", []) if isinstance(ultima_resposta, dict) else []
        ),
        "layout": ultima_layout,
        "raw": ultima_resposta,
        "emu_state": ultima_emu,
        "final_state": ultimo_estado,
        "audit": ultima_audit,
        "errors": erros_finais,
    }


# ============================================================
# RELATÓRIO
# ============================================================

def imprimir_resultado(resultado: Dict[str, Any]) -> str:
    lines = []
    success = resultado.get("success", False)
    lines.append("=== STATUS FINAL: " + ("VALIDADO" if success else "NÃO VALIDADO") + " ===")

    layout = resultado.get("layout", [])
    audit = resultado.get("audit", {})
    emu_state = resultado.get("emu_state")
    stack_base = emu_state.stack_base if emu_state is not None else STACK_BASE

    lines.append("\n=== LAYOUT PROPOSTO PELO MODELO vs. AUDITORIA CONCRETA ===")
    lines.append("Slot  | Tipo           | Endereço Físico  | Valor (Hex)  | Auditoria de Hardware                | Detalhes")
    lines.append("-" * 128)

    for item in layout:
        slot = item["slot"]
        physical = stack_base + slot * 4
        audit_item = audit.get(slot, {"status": "SEM AUDITORIA", "details": ""})

        lines.append(
            f"{slot:<5} | {item['type']:<14} | {hex32(physical):<16} | {item['valor_hex']:<12} | "
            f"{audit_item['status']:<34} | {audit_item['details']}"
        )

    errors = resultado.get("errors", [])
    if errors:
        lines.append("\n=== ERROS / FALHAS LÓGICAS ===")
        for error in errors:
            lines.append(f"- {error}")

    final_state = resultado.get("final_state", {})
    if final_state:
        lines.append("\n=== ESTADO FINAL DA CPU ===")
        for reg in ("EAX", "EBX", "ECX", "EDX", "ESI", "EDI", "EBP"):
            lines.append(f"{reg}: {hex32(final_state.get(reg, 0))}")
        lines.append(f"EIP: {hex32(final_state.get('EIP', 0))}")
        lines.append(f"ESP: {hex32(final_state.get('ESP', 0))}")

    if emu_state is not None:
        lines.append("\n=== TRACE DE EXECUÇÃO E MEMÓRIA ===")
        for trace in emu_state.trace:
            lines.append(
                f"\n[{trace.step_index:03d}] "
                f"EIP: {hex32(trace.eip)} -> {hex32(trace.eip_after or trace.eip)} | "
                f"ESP: {hex32(trace.esp_before)} -> {hex32(trace.esp_after)} | "
                f"ASM: {trace.asm_context}"
            )
            for mem in trace.mem_accesses:
                operation = "WRITE" if mem.is_write else "READ"
                region = "STACK" if mem.is_stack else "MEM"
                lines.append(
                    f"      -> {operation} [{region}]: "
                    f"Addr {hex32(mem.address)} | Size {mem.size} | Val {hex32(mem.value)}"
                )

    raw = resultado.get("raw")
    if isinstance(raw, dict):
        lines.append("\n=== REPRESENTAÇÃO COMPACTA PRODUZIDA PELO LLM ===")
        lines.append("\nSeleções:\n" + json.dumps(raw.get("s", []), ensure_ascii=False))
        lines.append("\nLayout compacto:\n" + json.dumps(raw.get("l", []), ensure_ascii=False))

    return "\n".join(lines)


def salvar_resultado(texto: str) -> None:
    Path(ARQUIVO_SAIDA).write_text(texto, encoding="utf-8")
    print(f"\n[OK] Relatório escrito em: '{ARQUIVO_SAIDA}'")


# ============================================================
# MAIN
# ============================================================

def main() -> None:
    print("==================================================")
    print(" SÍNTESE E VALIDAÇÃO x86 32-bit (Semântica JSON)")
    print("==================================================")

    api_key = os.getenv("GROQ_API_KEY")
    if not api_key:
        raise RuntimeError("GROQ_API_KEY não está definida.")

    client = Groq(api_key=api_key)
    print("[*] Cliente Groq conectado com sucesso.")

    if not CAMINHO_TODOS_BLOCOS.exists():
        raise FileNotFoundError(CAMINHO_TODOS_BLOCOS)
    if not CAMINHO_CADEIA_ALVO.exists():
        raise FileNotFoundError(CAMINHO_CADEIA_ALVO)
    if not CAMINHO_AMBIENTE.exists():
        raise FileNotFoundError(CAMINHO_AMBIENTE)

    env = carregar_ambiente(CAMINHO_AMBIENTE)

    (candidates_by_step, gadget_by_id, gadget_by_address) = carregar_catalogo(CAMINHO_TODOS_BLOCOS)
    print(f"[*] Gadgets carregados: {len(gadget_by_id)}")

    steps = extrair_target_steps(CAMINHO_CADEIA_ALVO)
    print(f"[*] Passos da cadeia alvo: {len(steps)}")
    print("\n[*] STACK_DATA por passo:")
    for step in steps:
        values = {reg: hex32(value) for reg, value in step.stack_data.items()}
        print(f"  Passo {step.index}: {json.dumps(values, ensure_ascii=False)}")

    print("\n--- FASE 1: BUSCA DE EQUIVALÊNCIA SEMÂNTICA ---")
    cache_blocos = executar_fase1(client=client, steps=steps, candidates_by_step=candidates_by_step, gadget_by_id=gadget_by_id)

    resultado = executar_fase2(client=client, steps=steps, cache_blocos=cache_blocos, gadget_by_id=gadget_by_id, env=env)

    relatorio = imprimir_resultado(resultado)
    print(relatorio)
    salvar_resultado(relatorio)


if __name__ == "__main__":
    main()