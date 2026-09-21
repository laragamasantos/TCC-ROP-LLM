import json
import multiprocessing
import re

from collections import defaultdict
from concurrent.futures import ProcessPoolExecutor
from pathlib import Path
from typing import (
    Dict,
    Any,
    Optional,
    List,
    Tuple,
    Set,
)

import keystone

from unicorn import (
    Uc,
    UcError,
    UC_ARCH_X86,
    UC_MODE_32,
    UC_PROT_ALL,
    UC_HOOK_CODE,
    UC_HOOK_MEM_READ,
    UC_HOOK_MEM_WRITE,
    UC_HOOK_MEM_READ_UNMAPPED,
    UC_HOOK_MEM_WRITE_UNMAPPED,
    UC_MEM_READ,
    UC_MEM_WRITE,
    UC_MEM_READ_UNMAPPED,
    UC_MEM_WRITE_UNMAPPED,
)

from unicorn.x86_const import (
    UC_X86_REG_EAX,
    UC_X86_REG_EBX,
    UC_X86_REG_ECX,
    UC_X86_REG_EDX,
    UC_X86_REG_ESI,
    UC_X86_REG_EDI,
    UC_X86_REG_EBP,
    UC_X86_REG_ESP,
    UC_X86_REG_EFLAGS,
)


# =============================================================================
# CONFIGURAÇÃO
# =============================================================================

ARQUIVO_GADGETS_BRUTO = Path(
    r"gadgets-unicos-dlls-selecionadas.txt"
)

ARQUIVO_CADEIA_ALVO = Path(
    r"cadeia_alvo_virtualprotect.txt"
)

ARQUIVO_CATALOGO = Path(
    r"catalogo_semantico.jsonl"
)

ARQUIVO_CANDIDATOS_GLOBAL = Path(
    r"candidatos_llm_virtualprotect.jsonl"
)

DIRETORIO_CANDIDATOS_POR_ETAPA = Path(
    r"candidatos_por_etapa"
)


# =============================================================================
# CONFIGURAÇÃO DO EMULADOR
# =============================================================================

CODE_BASE = 0x00400000
STACK_BASE = 0x00100000
PAGE_SIZE = 0x4000

MAX_INSTRUCOES_EMULACAO = 100
NUM_ESTADOS_TESTE = 5


# =============================================================================
# CONFIGURAÇÃO DO FILTRO
# =============================================================================

# Quantos candidatos manter para cada etapa da cadeia.
MAX_CANDIDATOS_POR_ALVO = 10

# Evita que variantes quase idênticas dominem uma etapa.
MAX_POR_GRUPO = 2

# Limite máximo da pontuação.
DISTANCIA_MAXIMA = 11.0


# =============================================================================
# REGISTRADORES
# =============================================================================

REGISTRADORES = {
    "EAX": UC_X86_REG_EAX,
    "EBX": UC_X86_REG_EBX,
    "ECX": UC_X86_REG_ECX,
    "EDX": UC_X86_REG_EDX,
    "ESI": UC_X86_REG_ESI,
    "EDI": UC_X86_REG_EDI,
    "EBP": UC_X86_REG_EBP,
    "ESP": UC_X86_REG_ESP,
    "EFLAGS": UC_X86_REG_EFLAGS,
}

REGISTRADORES_GERAIS = {
    "EAX",
    "EBX",
    "ECX",
    "EDX",
    "ESI",
    "EDI",
    "EBP",
    "ESP",
}

SUBREGISTRADORES = {
    "AL": "EAX",
    "AH": "EAX",
    "BL": "EBX",
    "BH": "EBX",
    "CL": "ECX",
    "CH": "ECX",
    "DL": "EDX",
    "DH": "EDX",
}


# =============================================================================
# FLAGS
# =============================================================================

FLAGS = {
    "CF": 0x00000001,
    "PF": 0x00000004,
    "AF": 0x00000010,
    "ZF": 0x00000040,
    "SF": 0x00000080,
    "OF": 0x00000800,
}


# =============================================================================
# ESTADOS DE TESTE
# =============================================================================

ESTADOS_TESTE = [
    {
        "EAX": 0x11111111,
        "EBX": 0x22222222,
        "ECX": 0x33333333,
        "EDX": 0x44444444,
        "ESI": 0x55555555,
        "EDI": 0x66666666,
        "EBP": 0x77777777,
    },
    {
        "EAX": 0x10203040,
        "EBX": 0x50607080,
        "ECX": 0x90A0B0C0,
        "EDX": 0xD0E0F000,
        "ESI": 0x12345678,
        "EDI": 0x87654321,
        "EBP": 0xCAFEBABE,
    },
    {
        "EAX": 0x13579BDF,
        "EBX": 0x2468ACE0,
        "ECX": 0x0F1E2D3C,
        "EDX": 0x4B5A6978,
        "ESI": 0x89ABCDEF,
        "EDI": 0x10293847,
        "EBP": 0x55667788,
    },
    {
        "EAX": 0xDEADBEEF,
        "EBX": 0x31415926,
        "ECX": 0x27182818,
        "EDX": 0xA5A5A5A5,
        "ESI": 0x5A5A5A5A,
        "EDI": 0x01020304,
        "EBP": 0xFEDCBA98,
    },
    {
        "EAX": 0xCAFEBABE,
        "EBX": 0x0BADF00D,
        "ECX": 0x11223344,
        "EDX": 0x55667788,
        "ESI": 0x99AABBCC,
        "EDI": 0xDDEEFF00,
        "EBP": 0x12345678,
    },
]


# =============================================================================
# KEYSTONE
# =============================================================================

_ks_engine = None


def get_keystone_engine():
    global _ks_engine

    if _ks_engine is None:
        _ks_engine = keystone.Ks(
            keystone.KS_ARCH_X86,
            keystone.KS_MODE_32,
        )

    return _ks_engine


# =============================================================================
# NORMALIZAÇÃO
# =============================================================================

def normalizar_assembly(
    texto: str,
) -> str:

    texto = texto.strip()

    for prefixo in (
        "DWORD PTR DS:",
        "DWORD PTR SS:",
        "DWORD PTR FS:",
        "DWORD PTR GS:",
    ):
        texto = texto.replace(
            prefixo,
            "DWORD PTR ",
        )

    texto = re.sub(
        r"\s+",
        " ",
        texto,
    )

    texto = re.sub(
        r"\s*;\s*",
        "; ",
        texto,
    )

    return texto.strip()


def separar_instrucoes(
    assembly: str,
) -> List[str]:

    return [
        x.strip()
        for x in normalizar_assembly(
            assembly
        ).split(";")
        if x.strip()
    ]


# =============================================================================
# PARSER DO ARQUIVO DE GADGETS
# =============================================================================

def parsear_linha_gadget(
    linha: str,
) -> Optional[Tuple[str, str]]:

    linha = linha.strip()

    if not linha or ":" not in linha:
        return None

    endereco, assembly = linha.split(
        ":",
        1,
    )

    endereco = endereco.strip()

    assembly = normalizar_assembly(
        assembly
    )

    if not endereco or not assembly:
        return None

    return endereco, assembly


# =============================================================================
# TERMINADOR
# =============================================================================

def classificar_terminador(
    instrucao: str,
) -> Tuple[str, int]:

    texto = instrucao.lower().strip()

    match = re.fullmatch(
        r"ret(?:n)?(?:\s+(.+))?",
        texto,
    )

    if match:

        argumento = match.group(1)

        if argumento is None:
            return "ret", 0

        try:
            return (
                "ret",
                int(argumento, 0),
            )
        except ValueError:
            return "ret", 0

    match = re.fullmatch(
        r"retf(?:\s+(.+))?",
        texto,
    )

    if match:

        argumento = match.group(1)

        if argumento is None:
            return "retf", 0

        try:
            return (
                "retf",
                int(argumento, 0),
            )
        except ValueError:
            return "retf", 0

    return "none", 0


def eh_ret(
    instrucao: str,
) -> bool:

    tipo, _ = classificar_terminador(
        instrucao
    )

    return tipo == "ret"


# =============================================================================
# CONTROLE DE FLUXO NÃO SUPORTADO
# =============================================================================

def possui_controle_nao_suportado(
    instrucoes: List[str],
) -> bool:

    if not instrucoes:
        return True

    for instrucao in instrucoes[:-1]:

        if re.search(
            r"\b(?:jmp|call|j[a-z]+|loop|"
            r"loope|loopne|syscall|sysenter|"
            r"int|iret|iretd|retf)\b",
            instrucao,
            flags=re.IGNORECASE,
        ):
            return True

    return False


# =============================================================================
# MONTAGEM
# =============================================================================

def montar_gadget(
    assembly: str,
) -> Tuple[bytes, List[int]]:

    instrucoes = separar_instrucoes(
        assembly
    )

    if not instrucoes:
        raise ValueError(
            "Gadget vazio."
        )

    ks = get_keystone_engine()

    codigo = bytearray()
    offsets = []

    for instrucao in instrucoes:

        offsets.append(
            len(codigo)
        )

        opcodes, _ = ks.asm(
            instrucao
        )

        if not opcodes:
            raise ValueError(
                f"Falha ao montar: {instrucao}"
            )

        codigo.extend(
            opcodes
        )

    return bytes(codigo), offsets

def hex32(value: int) -> str:
    return f"0x{value & 0xFFFFFFFF:08x}"


# =============================================================================
# ESTADO
# =============================================================================

def capturar_estado(
    mu: Uc,
) -> Dict[str, int]:

    return {
        nome:
            int(
                mu.reg_read(constante)
            ) & 0xFFFFFFFF
        for nome, constante
        in REGISTRADORES.items()
    }


def descobrir_flags_alteradas(
    antes: int,
    depois: int,
) -> Set[str]:

    resultado = set()

    for nome, mascara in FLAGS.items():

        if bool(
            antes & mascara
        ) != bool(
            depois & mascara
        ):
            resultado.add(nome)

    return resultado


# =============================================================================
# HOOK DE MEMÓRIA NÃO MAPEADA
# =============================================================================

def hook_memoria_nao_mapeada(
    mu,
    acesso,
    endereco,
    tamanho,
    valor,
    user_data,
):

    pagina = (
        endereco
        & ~(PAGE_SIZE - 1)
    )

    try:

        mu.mem_map(
            pagina,
            PAGE_SIZE,
            UC_PROT_ALL,
        )

        if acesso == UC_MEM_READ_UNMAPPED:

            mu.mem_write(
                pagina,
                b"\xAA" * PAGE_SIZE,
            )

        elif acesso == UC_MEM_WRITE_UNMAPPED:

            mu.mem_write(
                pagina,
                b"\x00" * PAGE_SIZE,
            )

        return True

    except UcError:

        return False


# =============================================================================
# HOOK DE MEMÓRIA
# =============================================================================

def hook_memoria(
    mu,
    acesso,
    endereco,
    tamanho,
    valor,
    user_data,
):

    eventos = user_data[
        "memory_events"
    ]

    if len(eventos) >= 200:
        return

    if acesso == UC_MEM_READ:

        eventos.append(
            {
                "type": "READ",
                "address": hex(
                    endereco & 0xFFFFFFFF
                ),
                "size": int(tamanho),
                "is_stack":
                    STACK_BASE
                    <= endereco
                    <
                    STACK_BASE + PAGE_SIZE,
            }
        )

    elif acesso == UC_MEM_WRITE:

        eventos.append(
            {
                "type": "WRITE",
                "address": hex(
                    endereco & 0xFFFFFFFF
                ),
                "size": int(tamanho),
                "is_stack":
                    STACK_BASE
                    <= endereco
                    <
                    STACK_BASE + PAGE_SIZE,
            }
        )


# =============================================================================
# HOOK DO RET
# =============================================================================

def hook_codigo(
    mu,
    endereco,
    tamanho,
    user_data,
):

    info = user_data[
        "ret_addresses"
    ].get(
        endereco
    )

    if info is None:
        return

    immediate = info[
        "immediate"
    ]

    esp_antes = mu.reg_read(
        UC_X86_REG_ESP
    )

    esp_depois = (
        esp_antes
        + 4
        + immediate
    ) & 0xFFFFFFFF

    mu.reg_write(
        UC_X86_REG_ESP,
        esp_depois
    )

    user_data[
        "terminated"
    ] = True

    user_data[
        "termination"
    ] = {
        "type": "RET",
        "immediate": immediate,
        "eip_source": "STACK",
        "esp_before":
            hex(esp_antes),
        "esp_after":
            hex(esp_depois),
    }

    mu.emu_stop()


# =============================================================================
# STACK
# =============================================================================

def inicializar_stack(
    mu: Uc,
    esp: int,
):

    for i in range(256):

        endereco = (
            esp
            + i * 4
        )

        valor = (
            0xA0000000
            + i
        ) & 0xFFFFFFFF

        mu.mem_write(
            endereco,
            valor.to_bytes(
                4,
                "little",
            ),
        )


# =============================================================================
# EXECUÇÃO CONCRETA
# =============================================================================

def executar_teste(
    opcodes: bytes,
    offsets: List[int],
    instrucoes: List[str],
    estado_regs: Dict[str, int],
) -> Dict[str, Any]:

    resultado = {
        "status": "error",
        "estado_inicial": {},
        "estado_final": {},
        "memory_events": [],
        "flags_changed": [],
        "terminated_at_ret": False,
        "termination": None,
        "error": None,
    }

    try:

        mu = Uc(
            UC_ARCH_X86,
            UC_MODE_32,
        )

        mu.mem_map(
            CODE_BASE,
            PAGE_SIZE,
            UC_PROT_ALL,
        )

        mu.mem_map(
            STACK_BASE,
            PAGE_SIZE,
            UC_PROT_ALL,
        )

        mu.mem_write(
            CODE_BASE,
            opcodes,
        )

        esp = (
            STACK_BASE
            + PAGE_SIZE // 2
        )

        mu.reg_write(
            UC_X86_REG_ESP,
            esp,
        )

        inicializar_stack(
            mu,
            esp,
        )

        for nome, valor in estado_regs.items():

            mu.reg_write(
                REGISTRADORES[nome],
                valor,
            )

        estado_inicial = capturar_estado(
            mu
        )

        contexto = {
            "memory_events": [],
            "terminated": False,
            "termination": None,
            "ret_addresses": {},
        }

        tipo_ret, immediate = (
            classificar_terminador(
                instrucoes[-1]
            )
        )

        if tipo_ret != "ret":

            resultado[
                "status"
            ] = "invalid_terminator"

            return resultado

        endereco_ret = (
            CODE_BASE
            + offsets[-1]
        )

        contexto[
            "ret_addresses"
        ][
            endereco_ret
        ] = {
            "immediate":
                immediate
        }

        mu.hook_add(
            UC_HOOK_CODE,
            hook_codigo,
            contexto,
        )

        mu.hook_add(
            UC_HOOK_MEM_READ_UNMAPPED
            | UC_HOOK_MEM_WRITE_UNMAPPED,
            hook_memoria_nao_mapeada,
        )

        mu.hook_add(
            UC_HOOK_MEM_READ
            | UC_HOOK_MEM_WRITE,
            hook_memoria,
            contexto,
        )

        mu.emu_start(
            CODE_BASE,
            CODE_BASE + len(opcodes),
            count=MAX_INSTRUCOES_EMULACAO,
        )

        estado_final = capturar_estado(
            mu
        )

        resultado[
            "estado_inicial"
        ] = estado_inicial

        resultado[
            "estado_final"
        ] = estado_final

        resultado[
            "memory_events"
        ] = contexto[
            "memory_events"
        ]

        resultado[
            "terminated_at_ret"
        ] = contexto[
            "terminated"
        ]

        resultado[
            "termination"
        ] = contexto[
            "termination"
        ]

        resultado[
            "flags_changed"
        ] = sorted(
            descobrir_flags_alteradas(
                estado_inicial[
                    "EFLAGS"
                ],
                estado_final[
                    "EFLAGS"
                ],
            )
        )

        if contexto[
            "terminated"
        ]:

            resultado[
                "status"
            ] = "success"

        else:

            resultado[
                "status"
            ] = "execution_error"

            resultado[
                "error"
            ] = "RET não alcançado."

    except UcError as exc:

        resultado[
            "status"
        ] = "execution_error"

        resultado[
            "error"
        ] = str(exc)

    except Exception as exc:

        resultado[
            "status"
        ] = "internal_error"

        resultado[
            "error"
        ] = repr(exc)

    return resultado


# =============================================================================
# EXPRESSÕES SIMBÓLICAS
# =============================================================================

def expr_reg(reg: str) -> Tuple:
    return ("REG", reg)


def expr_const(valor: int) -> Tuple:
    return ("CONST", valor & 0xFFFFFFFF)


def expr_stack(indice: int) -> Tuple:
    return ("STACK", indice)


def expr_mem(endereco: Tuple) -> Tuple:
    return ("MEM", endereco)


def expr_unary(op: str, valor: Tuple) -> Tuple:
    return ("UNARY", op, valor)


def expr_binary(
    op: str,
    esquerda: Tuple,
    direita: Tuple,
) -> Tuple:
    return (
        "BINARY",
        op,
        esquerda,
        direita,
    )


def expr_unknown(motivo: str) -> Tuple:
    return ("UNKNOWN", motivo)


# =============================================================================
# EXPRESSÃO -> TEXTO
# =============================================================================

def expr_to_string(
    expr: Tuple,
) -> str:

    if not expr:
        return "UNKNOWN"

    tipo = expr[0]

    if tipo == "REG":
        return expr[1]

    if tipo == "CONST":
        return hex(expr[1])

    if tipo == "STACK":
        return f"STACK[{expr[1]}]"

    if tipo == "MEM":
        return (
            "MEM["
            + expr_to_string(expr[1])
            + "]"
        )

    if tipo == "UNARY":
        return (
            f"{expr[1]}("
            f"{expr_to_string(expr[2])}"
            f")"
        )

    if tipo == "BINARY":
        return (
            "("
            + expr_to_string(expr[2])
            + f" {expr[1]} "
            + expr_to_string(expr[3])
            + ")"
        )

    return "UNKNOWN"


# =============================================================================
# CANONICALIZAÇÃO
# =============================================================================

def canonicalizar_expr(
    expr: Tuple,
) -> Tuple:

    if not expr:
        return (
            "UNKNOWN",
            "EMPTY",
        )

    tipo = expr[0]

    if tipo in {
        "REG",
        "CONST",
        "STACK",
        "UNKNOWN",
    }:
        return expr

    if tipo == "MEM":

        return (
            "MEM",
            canonicalizar_expr(
                expr[1]
            ),
        )

    if tipo == "UNARY":

        return (
            "UNARY",
            expr[1],
            canonicalizar_expr(
                expr[2]
            ),
        )

    if tipo == "BINARY":

        op = expr[1]

        esquerda = canonicalizar_expr(
            expr[2]
        )

        direita = canonicalizar_expr(
            expr[3]
        )

        if op in {
            "ADD",
            "XOR",
            "OR",
            "AND",
        }:

            if repr(esquerda) > repr(direita):

                esquerda, direita = (
                    direita,
                    esquerda,
                )

        return (
            "BINARY",
            op,
            esquerda,
            direita,
        )

    return (
        "UNKNOWN",
        "UNSUPPORTED",
    )


# =============================================================================
# ORIGEM
# =============================================================================

def classificar_origem(
    expr: Tuple,
) -> str:

    if not expr:
        return "UNKNOWN"

    tipo = expr[0]

    if tipo == "STACK":
        return "STACK"

    if tipo == "REG":
        return f"REGISTER:{expr[1]}"

    if tipo == "CONST":
        return "CONSTANT"

    if tipo == "MEM":
        return "MEMORY"

    if tipo == "UNARY":
        return "ARITHMETIC"

    if tipo == "BINARY":
        return "ARITHMETIC"

    return "UNKNOWN"


# =============================================================================
# REGISTRADORES
# =============================================================================

def normalizar_registro(
    reg: str,
) -> Optional[str]:

    reg = reg.strip().upper()

    if reg in REGISTRADORES_GERAIS:
        return reg

    return SUBREGISTRADORES.get(
        reg
    )


def descobrir_registradores(
    assembly: str,
) -> Set[str]:

    texto = assembly.upper()

    encontrados = set()

    for reg in REGISTRADORES_GERAIS:

        if re.search(
            rf"\b{reg}\b",
            texto,
        ):
            encontrados.add(reg)

    for subreg, base in (
        SUBREGISTRADORES.items()
    ):

        if re.search(
            rf"\b{subreg}\b",
            texto,
        ):
            encontrados.add(base)

    return encontrados


# =============================================================================
# CONSTANTES
# =============================================================================

def extrair_constantes(
    assembly: str,
) -> Set[int]:

    resultado = set()

    for token in re.findall(
        r"0x[0-9A-Fa-f]+|\b\d+\b",
        assembly,
    ):

        try:

            resultado.add(
                int(
                    token,
                    0,
                )
                & 0xFFFFFFFF
            )

        except ValueError:
            pass

    return resultado


# =============================================================================
# OPERANDOS
# =============================================================================

def limpar_operando(
    operand: str,
) -> str:

    operand = operand.strip()

    for prefixo in (
        "DWORD PTR ",
        "WORD PTR ",
        "BYTE PTR ",
        "DS:",
        "SS:",
        "FS:",
        "GS:",
    ):
        operand = operand.replace(
            prefixo,
            "",
        )

    return operand.strip()


def parsear_constante(
    texto: str,
) -> Optional[int]:

    try:

        return (
            int(
                texto.strip(),
                0,
            )
            & 0xFFFFFFFF
        )

    except ValueError:

        return None


def operand_to_expr(
    operand: str,
    estado: Dict[str, Tuple],
) -> Tuple:

    operand = limpar_operando(
        operand
    )

    reg = normalizar_registro(
        operand
    )

    if reg:

        return estado.get(
            reg,
            expr_reg(reg),
        )

    constante = parsear_constante(
        operand
    )

    if constante is not None:
        return expr_const(
            constante
        )

    # [REG]
    match = re.fullmatch(
        r"\[\s*([A-Za-z0-9]+)\s*\]",
        operand,
    )

    if match:

        reg = normalizar_registro(
            match.group(1)
        )

        if reg:

            return expr_mem(
                estado.get(
                    reg,
                    expr_reg(reg),
                )
            )

    # [REG + IMM] / [REG - IMM]
    match = re.fullmatch(
        r"\[\s*([A-Za-z0-9]+)"
        r"\s*([+-])\s*"
        r"(0x[0-9A-Fa-f]+|\d+)\s*\]",
        operand,
    )

    if match:

        reg = normalizar_registro(
            match.group(1)
        )

        if reg:

            valor = int(
                match.group(3),
                0,
            )

            if match.group(2) == "-":
                valor = -valor

            return expr_mem(
                expr_binary(
                    "ADD",
                    estado.get(
                        reg,
                        expr_reg(reg),
                    ),
                    expr_const(valor),
                )
            )

    return expr_unknown(
        operand
    )


# =============================================================================
# MNEMÔNICOS
# =============================================================================

def descobrir_mnemonicos(
    instrucoes: List[str],
) -> List[str]:

    resultado = []

    for instrucao in instrucoes:

        match = re.match(
            r"([a-z][a-z0-9]*)",
            instrucao.lower(),
        )

        if match:

            resultado.append(
                match.group(1).upper()
            )

    return resultado


# =============================================================================
# ANÁLISE SIMBÓLICA
# =============================================================================

def executar_simbolicamente(
    instrucoes: List[str],
) -> Dict[str, Any]:

    estado = {
        reg:
            expr_reg(reg)
        for reg in REGISTRADORES_GERAIS
    }

    stack = []

    stack_counter = 0

    value_flow = {}

    transformations = set()

    memory_read = False
    memory_write = False

    stack_read = False
    stack_write = False

    eip_expression = expr_unknown(
        "NOT_SET"
    )

    unknown_instructions = []

    # -------------------------------------------------------------------------
    # PUSHAD
    # -------------------------------------------------------------------------

    def processar_pushad():

        nonlocal stack
        nonlocal stack_write

        original_esp = expr_reg(
            "ESP_OLD"
        )

        # Estado da stack após PUSHAD:
        #
        # topo -> EDI
        #        ESI
        #        EBP
        #        ESP antigo
        #        EBX
        #        EDX
        #        ECX
        #        EAX
        #
        # Isso é a ordem que importa para o RET que vem depois.
        valores = [
            estado["EDI"],
            estado["ESI"],
            estado["EBP"],
            original_esp,
            estado["EBX"],
            estado["EDX"],
            estado["ECX"],
            estado["EAX"],
        ]

        stack = (
            valores
            + stack
        )

        stack_write = True

        transformations.add(
            "PUSHAD"
        )

    # -------------------------------------------------------------------------
    # Execução simbólica
    # -------------------------------------------------------------------------

    for instrucao in instrucoes:

        texto = instrucao.lower().strip()

        # ---------------------------------------------------------------------
        # POP
        # ---------------------------------------------------------------------

        match = re.fullmatch(
            r"pop\s+(.+)",
            texto,
        )

        if match:

            destino = normalizar_registro(
                match.group(1)
            )

            if destino:

                if stack:

                    valor = stack.pop(
                        0
                    )

                else:

                    valor = expr_stack(
                        stack_counter
                    )

                    stack_counter += 1

                estado[
                    destino
                ] = valor

                value_flow[
                    destino
                ] = valor

                stack_read = True

                transformations.add(
                    "STACK_TO_REGISTER"
                )

                continue

        # ---------------------------------------------------------------------
        # PUSHAD
        # ---------------------------------------------------------------------

        if re.fullmatch(
            r"pushad",
            texto,
        ):

            processar_pushad()

            continue

        # ---------------------------------------------------------------------
        # PUSH
        # ---------------------------------------------------------------------

        match = re.fullmatch(
            r"push\s+(.+)",
            texto,
        )

        if match:

            valor = operand_to_expr(
                match.group(1),
                estado,
            )

            stack.insert(
                0,
                valor
            )

            stack_write = True

            transformations.add(
                "REGISTER_TO_STACK"
            )

            continue

        # ---------------------------------------------------------------------
        # XCHG
        # ---------------------------------------------------------------------

        match = re.fullmatch(
            r"xchg\s+([^,]+),\s*(.+)",
            texto,
        )

        if match:

            a = normalizar_registro(
                match.group(1)
            )

            b = normalizar_registro(
                match.group(2)
            )

            if a and b:

                antigo_a = estado[a]
                antigo_b = estado[b]

                estado[a] = antigo_b
                estado[b] = antigo_a

                value_flow[a] = antigo_b
                value_flow[b] = antigo_a

                transformations.add(
                    "REGISTER_SWAP"
                )

                continue

        # ---------------------------------------------------------------------
        # MOV
        # ---------------------------------------------------------------------

        match = re.fullmatch(
            r"mov\s+([^,]+),\s*(.+)",
            texto,
        )

        if match:

            destino = normalizar_registro(
                match.group(1)
            )

            origem_texto = match.group(2)

            if destino:

                origem = operand_to_expr(
                    origem_texto,
                    estado,
                )

                if "[" in origem_texto:
                    memory_read = True

                estado[
                    destino
                ] = origem

                value_flow[
                    destino
                ] = origem

                tipo_origem = origem[0]

                if tipo_origem == "REG":

                    transformations.add(
                        "REGISTER_TRANSFER"
                    )

                elif tipo_origem == "MEM":

                    transformations.add(
                        "MEMORY_TO_REGISTER"
                    )

                elif tipo_origem == "CONST":

                    transformations.add(
                        "CONSTANT_TO_REGISTER"
                    )

                continue

            if "[" in match.group(1):

                memory_write = True

                transformations.add(
                    "REGISTER_TO_MEMORY"
                )

            continue

        # ---------------------------------------------------------------------
        # LEA
        # ---------------------------------------------------------------------

        match = re.fullmatch(
            r"lea\s+([^,]+),\s*(.+)",
            texto,
        )

        if match:

            destino = normalizar_registro(
                match.group(1)
            )

            if destino:

                origem = operand_to_expr(
                    match.group(2),
                    estado,
                )

                novo = expr_unary(
                    "LEA",
                    origem,
                )

                estado[
                    destino
                ] = novo

                value_flow[
                    destino
                ] = novo

                transformations.add(
                    "LEA"
                )

                continue

        # ---------------------------------------------------------------------
        # NEG
        # ---------------------------------------------------------------------

        match = re.fullmatch(
            r"neg\s+(.+)",
            texto,
        )

        if match:

            destino = normalizar_registro(
                match.group(1)
            )

            if destino:

                novo = expr_unary(
                    "NEG",
                    estado[
                        destino
                    ],
                )

                estado[
                    destino
                ] = novo

                value_flow[
                    destino
                ] = novo

                transformations.add(
                    "NEGATE"
                )

                continue

        # ---------------------------------------------------------------------
        # INC
        # ---------------------------------------------------------------------

        match = re.fullmatch(
            r"inc\s+(.+)",
            texto,
        )

        if match:

            destino = normalizar_registro(
                match.group(1)
            )

            if destino:

                novo = expr_binary(
                    "ADD",
                    estado[
                        destino
                    ],
                    expr_const(1),
                )

                estado[
                    destino
                ] = novo

                value_flow[
                    destino
                ] = novo

                transformations.add(
                    "INC"
                )

                continue

        # ---------------------------------------------------------------------
        # DEC
        # ---------------------------------------------------------------------

        match = re.fullmatch(
            r"dec\s+(.+)",
            texto,
        )

        if match:

            destino = normalizar_registro(
                match.group(1)
            )

            if destino:

                novo = expr_binary(
                    "SUB",
                    estado[
                        destino
                    ],
                    expr_const(1),
                )

                estado[
                    destino
                ] = novo

                value_flow[
                    destino
                ] = novo

                transformations.add(
                    "DEC"
                )

                continue

        # ---------------------------------------------------------------------
        # XOR
        # ---------------------------------------------------------------------

        match = re.fullmatch(
            r"xor\s+([^,]+),\s*(.+)",
            texto,
        )

        if match:

            destino = normalizar_registro(
                match.group(1)
            )

            origem = operand_to_expr(
                match.group(2),
                estado,
            )

            if destino:

                if (
                    origem[0] == "REG"
                    and
                    origem[1] == destino
                ):

                    novo = expr_const(
                        0
                    )

                    transformations.add(
                        "CLEAR"
                    )

                else:

                    novo = expr_binary(
                        "XOR",
                        estado[
                            destino
                        ],
                        origem,
                    )

                    transformations.add(
                        "LOGIC_XOR"
                    )

                estado[
                    destino
                ] = novo

                value_flow[
                    destino
                ] = novo

                continue

        # ---------------------------------------------------------------------
        # ADD / SUB / ADC / SBB
        # ---------------------------------------------------------------------

        match = re.fullmatch(
            r"(add|sub|adc|sbb)\s+"
            r"([^,]+),\s*(.+)",
            texto,
        )

        if match:

            operacao = (
                match.group(1)
                .upper()
            )

            destino = normalizar_registro(
                match.group(2)
            )

            origem = operand_to_expr(
                match.group(3),
                estado,
            )

            if destino:

                novo = expr_binary(
                    operacao,
                    estado[
                        destino
                    ],
                    origem,
                )

                estado[
                    destino
                ] = novo

                value_flow[
                    destino
                ] = novo

                transformations.add(
                    operacao
                )

                continue

        # ---------------------------------------------------------------------
        # AND / OR
        # ---------------------------------------------------------------------

        match = re.fullmatch(
            r"(and|or)\s+([^,]+),\s*(.+)",
            texto,
        )

        if match:

            operacao = (
                match.group(1)
                .upper()
            )

            destino = normalizar_registro(
                match.group(2)
            )

            origem = operand_to_expr(
                match.group(3),
                estado,
            )

            if destino:

                novo = expr_binary(
                    operacao,
                    estado[
                        destino
                    ],
                    origem,
                )

                estado[
                    destino
                ] = novo

                value_flow[
                    destino
                ] = novo

                transformations.add(
                    operacao
                )

                continue

        # ---------------------------------------------------------------------
        # RET
        # ---------------------------------------------------------------------

        tipo_ret, _ = (
            classificar_terminador(
                instrucao
            )
        )

        if tipo_ret == "ret":

            if stack:

                eip_expression = (
                    stack.pop(0)
                )

            else:

                eip_expression = (
                    expr_stack(
                        stack_counter
                    )
                )

                stack_counter += 1

            continue

        # ---------------------------------------------------------------------
        # NOP
        # ---------------------------------------------------------------------

        if texto == "nop":
            continue

        # ---------------------------------------------------------------------
        # Outras instruções
        # ---------------------------------------------------------------------

        unknown_instructions.append(
            instrucao
        )

    # -------------------------------------------------------------------------
    # EIP pertence a control_flow.
    # -------------------------------------------------------------------------

    return {
        "value_flow":
            {
                reg:
                    canonicalizar_expr(
                        expr
                    )
                for reg, expr
                in value_flow.items()
            },

        "eip_expression":
            canonicalizar_expr(
                eip_expression
            ),

        "transformations":
            sorted(
                transformations
            ),

        "memory_read":
            memory_read,

        "memory_write":
            memory_write,

        "stack_read":
            stack_read,

        "stack_write":
            stack_write,

        "unknown_instructions":
            unknown_instructions,
    }


# =============================================================================
# CATÁLOGO
# =============================================================================

def analisar_gadget(
    endereco: str,
    assembly: str,
    numero_linha: int,
) -> Dict[str, Any]:

    instrucoes = separar_instrucoes(
        assembly
    )

    registro = {
        "id":
            f"G{numero_linha:07d}",

        "source_line":
            numero_linha,

        "address":
            endereco,

        # Mantém o assembly completo.
        "asm":
            assembly,

        "instruction_count_total":
            len(instrucoes),

        "instruction_count_body":
            max(
                len(instrucoes) - 1,
                0,
            ),

        # As instruções são preservadas individualmente.
        "instructions":
            [
                {
                    "index":
                        i + 1,

                    "asm":
                        instrucao,

                    "is_terminator":
                        i == len(instrucoes) - 1
                        and eh_ret(instrucao),
                }
                for i, instrucao
                in enumerate(instrucoes)
            ],
    }

    if not instrucoes:

        registro[
            "status"
        ] = "empty"

        return registro

    if possui_controle_nao_suportado(
        instrucoes
    ):

        registro[
            "status"
        ] = "unsupported_control_flow"

        return registro

    tipo_ret, ret_imm = (
        classificar_terminador(
            instrucoes[-1]
        )
    )

    if tipo_ret == "retf":

        registro[
            "status"
        ] = "unsupported_terminator"

        return registro

    if tipo_ret != "ret":

        registro[
            "status"
        ] = "missing_ret"

        return registro

    try:

        opcodes, offsets = montar_gadget(
            assembly
        )

    except Exception as exc:

        registro[
            "status"
        ] = "assembly_error"

        registro[
            "error"
        ] = repr(exc)

        return registro

    execucoes = []

    for estado in ESTADOS_TESTE[
        :NUM_ESTADOS_TESTE
    ]:

        execucoes.append(
            executar_teste(
                opcodes,
                offsets,
                instrucoes,
                estado,
            )
        )

    sucessos = [
        x
        for x in execucoes
        if x[
            "status"
        ] == "success"
    ]

    if len(sucessos) == len(
        execucoes
    ):

        registro[
            "status"
        ] = "success"

    elif sucessos:

        registro[
            "status"
        ] = "partial_execution_error"

    else:

        registro[
            "status"
        ] = "execution_error"

    # =========================================================================
    # EFEITOS OBSERVACIONAIS
    # =========================================================================

    changed = set()
    preserved = set()
    flags_changed = set()

    stack_deltas = []

    memory_events = []

    for execucao in execucoes:

        ei = execucao.get(
            "estado_inicial",
            {}
        )

        ef = execucao.get(
            "estado_final",
            {}
        )

        if ei and ef:

            for reg in REGISTRADORES_GERAIS:

                if ei.get(reg) != ef.get(reg):

                    changed.add(
                        reg
                    )

                else:

                    preserved.add(
                        reg
                    )

            if (
                "ESP" in ei
                and "ESP" in ef
            ):

                stack_deltas.append(
                    (
                        ef["ESP"]
                        -
                        ei["ESP"]
                    )
                    & 0xFFFFFFFF
                )

        flags_changed.update(
            execucao.get(
                "flags_changed",
                []
            )
        )

        memory_events.extend(
            execucao.get(
                "memory_events",
                []
            )
        )

    stack_delta = (
        stack_deltas[0]
        if stack_deltas
        and len(
            set(stack_deltas)
        ) == 1
        else None
    )

    # =========================================================================
    # MEMÓRIA
    # =========================================================================

    stack_read = any(
        e["type"] == "READ"
        and e["is_stack"]
        for e in memory_events
    )

    stack_write = any(
        e["type"] == "WRITE"
        and e["is_stack"]
        for e in memory_events
    )

    memory_read = any(
        e["type"] == "READ"
        and not e["is_stack"]
        for e in memory_events
    )

    memory_write = any(
        e["type"] == "WRITE"
        and not e["is_stack"]
        for e in memory_events
    )

    # =========================================================================
    # SEMÂNTICA SIMBÓLICA
    # =========================================================================

    simbolico = executar_simbolicamente(
        instrucoes
    )

    mnemonicos = descobrir_mnemonicos(
        instrucoes
    )

    semantic = {
        "length":
            len(instrucoes),

        "body_length":
            len(instrucoes) - 1,

        "mnemonics":
            mnemonicos,

        "mnemonic_set":
            sorted(
                set(mnemonicos)
            ),

        "transformations":
            simbolico[
                "transformations"
            ],

        "registers_referenced":
            sorted(
                descobrir_registradores(
                    assembly
                )
            ),

        # ESP não entra aqui.
        "registers_changed":
            sorted(
                changed
                -
                {"ESP"}
            ),

        "registers_preserved":
            sorted(
                preserved
                -
                {"ESP"}
            ),

        "flags_changed":
            sorted(
                flags_changed
            ),

        "stack_read":
            stack_read
            or
            simbolico[
                "stack_read"
            ],

        "stack_write":
            stack_write
            or
            simbolico[
                "stack_write"
            ],

        "memory_read":
            memory_read
            or
            simbolico[
                "memory_read"
            ],

        "memory_write":
            memory_write
            or
            simbolico[
                "memory_write"
            ],

        "stack_delta":
            stack_delta,

        "pop_count":
            mnemonicos.count(
                "POP"
            ),

        "push_count":
            mnemonicos.count(
                "PUSH"
            ),

        "pushad_count":
            mnemonicos.count(
                "PUSHAD"
            ),

        "xchg_count":
            mnemonicos.count(
                "XCHG"
            ),

        "ret_immediate":
            ret_imm,

        "constants":
            sorted(
                extrair_constantes(
                    assembly
                )
            ),

        # -------------------------------------------------------------
        # Texto legível
        # -------------------------------------------------------------

        "value_flow":
            {
                reg:
                    expr_to_string(
                        expr
                    )
                for reg, expr
                in simbolico[
                    "value_flow"
                ].items()
            },

        # -------------------------------------------------------------
        # Estrutura usada pelo filtro.
        # -------------------------------------------------------------

        "value_flow_structured":
            {
                reg:
                    list(
                        expr
                    )
                for reg, expr
                in simbolico[
                    "value_flow"
                ].items()
            },

        "unknown_instructions":
            simbolico[
                "unknown_instructions"
            ],
    }

    registro[
        "semantic"
    ] = semantic

    # =========================================================================
    # CONTROLE DE FLUXO
    # =========================================================================

    registro[
        "control_flow"
    ] = {
        "terminator":
            "RET",

        "ret_immediate":
            ret_imm,

        "eip_source":
            classificar_origem(
                simbolico[
                    "eip_expression"
                ]
            ),

        "eip_expression":
            expr_to_string(
                simbolico[
                    "eip_expression"
                ]
            ),

        "eip_expression_structured":
            list(
                simbolico[
                    "eip_expression"
                ]
            ),

        "pushad":
            "PUSHAD" in mnemonicos,

        "has_stack_write_before_ret":
            (
                stack_write
                or
                simbolico[
                    "stack_write"
                ]
            ),
    }

    # =========================================================================
    # VALIDAÇÃO
    # =========================================================================

    registro[
        "validation"
    ] = {
        "tests_total":
            len(execucoes),

        "tests_successful":
            len(sucessos),

        "all_tests_reached_ret":
            len(sucessos)
            ==
            len(execucoes),
    }

    return registro


# =============================================================================
# WORKER
# =============================================================================

def processar_linha(
    tarefa: Tuple[int, str],
) -> Optional[Dict[str, Any]]:

    numero, linha = tarefa

    parsed = parsear_linha_gadget(
        linha
    )

    if parsed is None:
        return None

    endereco, assembly = parsed

    return analisar_gadget(
        endereco,
        assembly,
        numero,
    )


# =============================================================================
# GERAÇÃO DO CATÁLOGO
# =============================================================================

def gerar_catalogo():

    if not ARQUIVO_GADGETS_BRUTO.exists():

        raise FileNotFoundError(
            ARQUIVO_GADGETS_BRUTO
        )

    with open(
        ARQUIVO_GADGETS_BRUTO,
        "r",
        encoding="utf-8",
        errors="ignore",
    ) as f:

        linhas = f.readlines()

    processos = (
        multiprocessing.cpu_count()
    )

    print()
    print(
        "========== GERAÇÃO DO CATÁLOGO =========="
    )

    print(
        f"[*] Linhas: {len(linhas)}"
    )

    print(
        f"[*] Processos: {processos}"
    )

    ARQUIVO_CATALOGO.parent.mkdir(
        parents=True,
        exist_ok=True,
    )

    contadores = defaultdict(int)

    with open(
        ARQUIVO_CATALOGO,
        "w",
        encoding="utf-8",
    ) as saida:

        tarefas = enumerate(
            linhas,
            start=1,
        )

        with ProcessPoolExecutor(
            max_workers=processos
        ) as executor:

            resultados = executor.map(
                processar_linha,
                tarefas,
                chunksize=100,
            )

            for resultado in resultados:

                if resultado is None:
                    continue

                status = resultado[
                    "status"
                ]

                contadores[
                    status
                ] += 1

                saida.write(
                    json.dumps(
                        resultado,
                        ensure_ascii=False,
                        separators=(",", ":"),
                    )
                    + "\n"
                )

    print()
    print(
        f"[OK] Catálogo criado: "
        f"{ARQUIVO_CATALOGO}"
    )

    print()
    print(
        "---------- STATUS ----------"
    )

    for status, quantidade in sorted(
        contadores.items()
    ):

        print(
            f"{status:30s}"
            f"{quantidade}"
        )


# =============================================================================
# JSONL
# =============================================================================

def carregar_jsonl(
    caminho: Path,
) -> List[Dict[str, Any]]:

    registros = []

    with open(
        caminho,
        "r",
        encoding="utf-8",
        errors="ignore",
    ) as f:

        for numero, linha in enumerate(
            f,
            start=1,
        ):

            linha = linha.strip()

            if not linha:
                continue

            try:

                registros.append(
                    json.loads(
                        linha
                    )
                )

            except json.JSONDecodeError as exc:

                print(
                    f"[!] JSON inválido "
                    f"em {caminho.name}, "
                    f"linha {numero}: "
                    f"{exc}"
                )

    return registros


# =============================================================================
# PARSER DA CADEIA
# =============================================================================

def parsear_cadeia(
    caminho: Path,
) -> List[Dict[str, Any]]:

    if not caminho.exists():

        raise FileNotFoundError(
            caminho
        )

    with open(
        caminho,
        "r",
        encoding="utf-8",
        errors="ignore",
    ) as f:

        linhas = [
            linha.rstrip()
            for linha in f
        ]

    etapas = []

    atual = None
    modo = None

    for linha in linhas:

        texto = linha.strip()

        if not texto:
            continue

        match = re.fullmatch(
            r"\[(\d+)\]",
            texto
        )

        if match:

            if atual is not None:
                etapas.append(
                    atual
                )

            atual = {
                "index":
                    int(
                        match.group(1)
                    ),

                "gadget":
                    None,

                "stack_data":
                    {},

                "postconditions":
                    {},
            }

            modo = None
            continue

        if atual is None:
            continue

        if texto.upper() == "GADGET:":

            modo = "gadget"
            continue

        if texto.upper() == "STACK DATA:":

            modo = "stack"
            continue

        if texto.upper() == "POSTCONDITION:":

            modo = "post"
            continue

        if modo == "gadget":
            texto_limpo = normalizar_assembly(texto)
            
            # ABORDAGEM ROBUSTA: Só é endereço direto se tiver o prefixo explícito.
            # Caso contrário, é tratado rigidamente como um gadget de assembly.
            if texto_limpo.upper().startswith(("DIRECT:", "API:", "PTR:")):
                atual["is_direct_address"] = True
                atual["gadget"] = re.sub(r"^(DIRECT|API|PTR):\s*", "", texto_limpo, flags=re.IGNORECASE)
            else:
                atual["is_direct_address"] = False
                atual["gadget"] = texto_limpo

            continue

        if modo == "stack":

            match = re.fullmatch(
                r"([A-Za-z0-9]+)"
                r"\s*<-\s*"
                r"(0x[0-9A-Fa-f]+|\d+)",
                texto,
            )

            if match:

                reg = (
                    match.group(1)
                    .upper()
                )

                valor = int(
                    match.group(2),
                    0,
                )

                atual[
                    "stack_data"
                ][reg] = (
                    valor
                    &
                    0xFFFFFFFF
                )

            continue

        if modo == "post":

            match = re.fullmatch(
                r"([A-Za-z0-9]+)"
                r"\s*==\s*"
                r"(0x[0-9A-Fa-f]+|\d+)",
                texto,
            )

            if match:

                reg = (
                    match.group(1)
                    .upper()
                )

                valor = int(
                    match.group(2),
                    0,
                )

                atual[
                    "postconditions"
                ][reg] = (
                    valor
                    &
                    0xFFFFFFFF
                )

    if atual is not None:
        etapas.append(
            atual
        )

    return [
        etapa
        for etapa in etapas
        if etapa.get(
            "gadget"
        )
    ]


# =============================================================================
# REQUISITOS DO ALVO
# =============================================================================

def criar_requisitos_alvo(etapa: Dict[str, Any]) -> Dict[str, Any]:
    if etapa.get("is_direct_address"):
        return {
            "is_direct_address": True,
            "requirements": {},
            "semantic": {},
            "length": 0,
            "body_length": 0,
            "mnemonics": set(),
            "transformations": set(),
            "stack_data": etapa["stack_data"],
            "postconditions": etapa["postconditions"],
        }

    """
    Obtém o fluxo simbólico do gadget-alvo.

    A POSTCONDITION fornece o valor concreto esperado.
    O gadget fornece a transformação estrutural.
    """

    instrucoes = separar_instrucoes(
        etapa[
            "gadget"
        ]
    )

    simbolico = executar_simbolicamente(
        instrucoes
    )

    requirements = {}

    # -------------------------------------------------------------------------
    # Requisitos das POSTCONDITIONS.
    # -------------------------------------------------------------------------

    for reg, valor in (
        etapa[
            "postconditions"
        ].items()
    ):

        if reg == "EIP":

            expr = simbolico[
                "eip_expression"
            ]

        else:

            expr = simbolico[
                "value_flow"
            ].get(
                reg,
                expr_unknown(
                    "NO_VALUE_FLOW"
                ),
            )

        requirements[
            reg
        ] = {
            "expression":
                list(
                    canonicalizar_expr(
                        expr
                    )
                ),

            "expression_text":
                expr_to_string(
                    expr
                ),

            "origin":
                classificar_origem(
                    expr
                ),

            "concrete_value":
                valor,
        }

    return {
        "requirements":
            requirements,

        "semantic":
            simbolico,

        "length":
            len(instrucoes),

        "body_length":
            max(
                len(instrucoes) - 1,
                0,
            ),

        "mnemonics":
            set(
                descobrir_mnemonicos(
                    instrucoes
                )
            ),

        "transformations":
            set(
                simbolico[
                    "transformations"
                ]
            ),

        "stack_data":
            etapa[
                "stack_data"
            ],

        "postconditions":
            etapa[
                "postconditions"
            ],
    }


# =============================================================================
# DISTÂNCIA ENTRE EXPRESSÕES
# =============================================================================

def distancia_expressoes(
    candidato: Tuple,
    alvo: Tuple,
) -> Tuple[float, str]:

    candidato = canonicalizar_expr(
        candidato
    )

    alvo = canonicalizar_expr(
        alvo
    )

    # Igualdade exata.
    if candidato == alvo:

        return (
            0.0,
            "expressão exatamente igual",
        )

    origem_c = classificar_origem(
        candidato
    )

    origem_a = classificar_origem(
        alvo
    )

    # Mesma origem.
    if origem_c == origem_a:

        # Mesma operação unária.
        if (
            candidato[0] == "UNARY"
            and alvo[0] == "UNARY"
            and candidato[1] == alvo[1]
        ):

            return (
                1.0,
                "mesma transformação unária",
            )

        # Mesma operação binária.
        if (
            candidato[0] == "BINARY"
            and alvo[0] == "BINARY"
            and candidato[1] == alvo[1]
        ):

            return (
                1.5,
                "mesma operação binária",
            )

        return (
            2.0,
            "mesma origem do valor",
        )

    # STACK e CONSTANT podem ser alternativas
    # para gerar um valor concreto exigido.
    if {
        origem_c,
        origem_a,
    } <= {
        "STACK",
        "CONSTANT",
    }:

        return (
            2.0,
            "origem concreta compatível",
        )

    return (
        4.0,
        "origem incompatível",
    )


# =============================================================================
# FEATURES DO CANDIDATO
# =============================================================================

def extrair_features(
    gadget: Dict[str, Any],
) -> Dict[str, Any]:

    semantic = gadget.get(
        "semantic",
        {}
    )

    control = gadget.get(
        "control_flow",
        {}
    )

    structured_flow = semantic.get(
        "value_flow_structured",
        {}
    )

    value_flow = {}

    for reg, expr in structured_flow.items():

        try:

            value_flow[
                reg
            ] = tuple(expr)

        except Exception:

            value_flow[
                reg
            ] = expr_unknown(
                "INVALID_EXPRESSION"
            )

    eip_structured = control.get(
        "eip_expression_structured"
    )

    if eip_structured is None:

        eip_expression = expr_unknown(
            "NO_EIP_EXPRESSION"
        )

    else:

        try:

            eip_expression = tuple(
                eip_structured
            )

        except Exception:

            eip_expression = expr_unknown(
                "INVALID_EIP_EXPRESSION"
            )

    return {
        "length":
            semantic.get(
                "length",
                gadget.get(
                    "instruction_count_total",
                    0,
                ),
            ),

        "body_length":
            semantic.get(
                "body_length",
                gadget.get(
                    "instruction_count_body",
                    0,
                ),
            ),

        "mnemonics":
            set(
                semantic.get(
                    "mnemonics",
                    []
                )
            ),

        "transformations":
            set(
                semantic.get(
                    "transformations",
                    []
                )
            ),

        "changed":
            set(
                semantic.get(
                    "registers_changed",
                    []
                )
            ),

        "referenced":
            set(
                semantic.get(
                    "registers_referenced",
                    []
                )
            ),

        "stack_read":
            bool(
                semantic.get(
                    "stack_read",
                    False
                )
            ),

        "stack_write":
            bool(
                semantic.get(
                    "stack_write",
                    False
                )
            ),

        "memory_read":
            bool(
                semantic.get(
                    "memory_read",
                    False
                )
            ),

        "memory_write":
            bool(
                semantic.get(
                    "memory_write",
                    False
                )
            ),

        "stack_delta":
            semantic.get(
                "stack_delta"
            ),

        "pushad":
            semantic.get(
                "pushad_count",
                0,
            ) > 0,

        "ret_immediate":
            semantic.get(
                "ret_immediate",
                0,
            ),

        "value_flow":
            value_flow,

        "eip_expression":
            eip_expression,

        "unknown_instructions":
            set(
                semantic.get(
                    "unknown_instructions",
                    []
                )
            ),
    }


# =============================================================================
# DISTÂNCIA DE UM CANDIDATO PARA UM ALVO
# =============================================================================

def calcular_distancia(
    candidato: Dict[str, Any],
    alvo: Dict[str, Any],
) -> Tuple[
    float,
    Dict[str, Any],
]:

    c = extrair_features(
        candidato
    )

    score = 0.0

    reasons = []
    warnings = []

    requirements = alvo.get(
        "requirements",
        {}
    )

    # =========================================================================
    # 1. FLUXO DE VALOR DAS POSTCONDITIONS
    # =========================================================================

    for reg, requirement in (
        requirements.items()
    ):

        target_expr = tuple(
            requirement[
                "expression"
            ]
        )

        candidate_expr = None

        if reg == "EIP":

            candidate_expr = c[
                "eip_expression"
            ]

        else:

            candidate_expr = c[
                "value_flow"
            ].get(
                reg
            )

        if candidate_expr is None:

            score += 6.0

            warnings.append(
                f"{reg}: candidato não apresenta "
                f"fluxo de valor identificável"
            )

            continue

        # ---------------------------------------------------------------------
        # Comparação das expressões.
        # ---------------------------------------------------------------------

        expr_score, expr_reason = (
            distancia_expressoes(
                candidate_expr,
                target_expr,
            )
        )

        score += expr_score

        if expr_score == 0:

            reasons.append(
                f"{reg}: {expr_reason}"
            )

        elif expr_score <= 2:

            reasons.append(
                f"{reg}: {expr_reason}"
            )

        else:

            warnings.append(
                f"{reg}: {expr_reason}"
            )

        # ---------------------------------------------------------------------
        # Valor concreto.
        # ---------------------------------------------------------------------

        target_value = requirement.get(
            "concrete_value"
        )

        # Candidato constante exatamente igual.
        if (
            target_value is not None
            and
            candidate_expr[0]
            ==
            "CONST"
            and
            candidate_expr[1]
            ==
            target_value
        ):

            score -= 2.0

            reasons.append(
                f"{reg}: produz diretamente "
                f"a constante esperada"
            )

        # Candidato alimentado pela stack.
        elif candidate_expr[0] == "STACK":

            score -= 1.0

            reasons.append(
                f"{reg}: valor pode ser "
                f"fornecido pela STACK"
            )

    # =========================================================================
    # 2. REGISTRADORES EXTRAS
    # =========================================================================

    outputs = set(
        requirements.keys()
    )

    # EIP não é GPR.
    outputs_gpr = (
        outputs
        &
        REGISTRADORES_GERAIS
    )

    changed_gpr = (
        c["changed"]
        &
        REGISTRADORES_GERAIS
    )

    extras = (
        changed_gpr
        -
        outputs_gpr
    )

    if extras:

        score += min(
            1.0
            + (
                len(extras)
                * 0.5
            ),
            3.0,
        )

        warnings.append(
            "registradores adicionais alterados: "
            +
            ", ".join(
                sorted(extras)
            )
        )

    # =========================================================================
    # 3. TRANSFORMAÇÕES
    # =========================================================================

    target_transforms = alvo.get(
        "transformations",
        set()
    )

    common = (
        c[
            "transformations"
        ]
        &
        target_transforms
    )

    if common:

        score -= min(
            len(common)
            * 0.75,
            2.5,
        )

        reasons.append(
            "transformações em comum: "
            +
            ", ".join(
                sorted(common)
            )
        )

    # =========================================================================
    # 4. STACK
    # =========================================================================

    target_stack_read = (
        "STACK_TO_REGISTER"
        in target_transforms
    )

    target_stack_write = (
        "REGISTER_TO_STACK"
        in target_transforms
        or
        "PUSHAD"
        in target_transforms
    )

    if target_stack_read:

        if c["stack_read"]:

            score -= 1.5

            reasons.append(
                "candidato lê a STACK"
            )

        else:

            score += 1.5

            warnings.append(
                "alvo depende de leitura da STACK"
            )

    if target_stack_write:

        if c["stack_write"]:

            score -= 1.0

            reasons.append(
                "candidato escreve na STACK"
            )

        else:

            score += 1.5

            warnings.append(
                "alvo depende de escrita na STACK"
            )

    # =========================================================================
    # 5. PUSHAD
    # =========================================================================

    target_pushad = (
        "PUSHAD"
        in target_transforms
    )

    if target_pushad:

        if c["pushad"]:

            score -= 1.5

            reasons.append(
                "candidato também possui PUSHAD"
            )

        else:

            score += 2.0

            warnings.append(
                "alvo possui PUSHAD"
            )

    # =========================================================================
    # 6. MEMÓRIA
    # =========================================================================

    target_memory_read = bool(
        alvo.get(
            "semantic",
            {}
        ).get(
            "memory_read",
            False
        )
    )

    if (
        target_memory_read
        !=
        c["memory_read"]
    ):

        score += 1.5

    # =========================================================================
    # 7. EIP
    # =========================================================================

    if "EIP" in outputs:

        if (
            c["eip_expression"][0]
            !=
            "UNKNOWN"
        ):

            reasons.append(
                "candidato possui "
                "expressão de EIP"
            )

        else:

            score += 3.0

            warnings.append(
                "não foi identificado "
                "fluxo de valor para EIP"
            )

    # =========================================================================
    # 8. COMPRIMENTO
    #
    # Penalização intencionalmente pequena.
    # =========================================================================

    target_length = alvo.get(
        "length",
        0,
    )

    candidate_length = c[
        "length"
    ]

    length_difference = abs(
        candidate_length
        -
        target_length
    )

    score += min(
        length_difference
        * 0.20,
        1.5,
    )

    # =========================================================================
    # 9. RET IMMEDIATE
    # =========================================================================

    target_instrucoes = separar_instrucoes(
        alvo.get(
            "gadget",
            ""
        )
    )

    target_ret_imm = 0

    if target_instrucoes:

        _, target_ret_imm = (
            classificar_terminador(
                target_instrucoes[-1]
            )
        )

    candidate_ret_imm = c[
        "ret_immediate"
    ]

    if (
        target_ret_imm
        !=
        candidate_ret_imm
    ):

        score += min(
            abs(
                target_ret_imm
                -
                candidate_ret_imm
            )
            / 16.0,
            2.0,
        )

    # =========================================================================
    # 10. INSTRUÇÕES DESCONHECIDAS
    # =========================================================================

    if c[
        "unknown_instructions"
    ]:

        score += min(
            len(
                c[
                    "unknown_instructions"
                ]
            )
            * 0.5,
            2.0,
        )

        warnings.append(
            "há instruções cuja semântica "
            "simbólica não foi identificada"
        )

    # =========================================================================
    # DETALHES
    # =========================================================================

    detalhes = {
        "requirements":
            {
                reg: {
                    "expression":
                        requirement[
                            "expression_text"
                        ],

                    "origin":
                        requirement[
                            "origin"
                        ],

                    "concrete_value":
                        (
                            hex(
                                requirement[
                                    "concrete_value"
                                ]
                            )
                            if requirement.get(
                                "concrete_value"
                            ) is not None
                            else None
                        ),
                }
                for reg, requirement
                in requirements.items()
            },

        "candidate_value_flow":
            {
                reg:
                    expr_to_string(
                        expr
                    )
                for reg, expr
                in c[
                    "value_flow"
                ].items()
            },

        "candidate_eip":
            expr_to_string(
                c[
                    "eip_expression"
                ]
            ),

        "reasons":
            reasons,

        "warnings":
            warnings,

        "target_length":
            target_length,

        "candidate_length":
            candidate_length,

        "length_difference":
            length_difference,

        "target_ret_immediate":
            target_ret_imm,

        "candidate_ret_immediate":
            candidate_ret_imm,
    }

    return (
        score,
        detalhes,
    )


# =============================================================================
# DIVERSIDADE
# =============================================================================

def chave_diversidade(
    gadget: Dict[str, Any],
) -> Tuple:

    semantic = gadget.get(
        "semantic",
        {}
    )

    return (
        semantic.get(
            "length"
        ),

        tuple(
            sorted(
                semantic.get(
                    "transformations",
                    []
                )
            )
        ),

        tuple(
            sorted(
                semantic.get(
                    "registers_changed",
                    []
                )
            )
        ),

        semantic.get(
            "stack_read",
            False
        ),

        semantic.get(
            "stack_write",
            False
        ),

        semantic.get(
            "memory_read",
            False
        ),

        semantic.get(
            "memory_write",
            False
        ),
    )


# =============================================================================
# VALIDADE DO GADGET
# =============================================================================

def gadget_utilizavel(
    gadget: Dict[str, Any],
) -> bool:

    status = gadget.get(
        "status"
    )

    if status == "success":
        return True

    if status == "partial_execution_error":

        return (
            gadget.get(
                "validation",
                {}
            ).get(
                "tests_successful",
                0
            )
            > 0
        )

    return False


# =============================================================================
# FILTRO DETERMINÍSTICO
# =============================================================================

def selecionar_candidatos(
    catalogo: List[Dict[str, Any]],
    alvos: List[Dict[str, Any]],
) -> List[Dict[str, Any]]:

    base = [
        gadget
        for gadget in catalogo
        if gadget_utilizavel(
            gadget
        )
    ]

    print()
    print("========== FILTRO ==========")
    print(f"[*] Gadgets utilizáveis: {len(base)}")

    resultado = []

    for alvo in alvos:
        
        # === TRATAMENTO PARA ENDEREÇOS DIRETOS / APIS ===
        if alvo.get("is_direct_address"):
            print(f"\nAlvo [{alvo['index']:02d}] (Endereço Direto/API): {alvo['gadget']}")
            
            # Resolve o endereço real: tenta pegar da postcondition EIP ou extrai do texto se for hex
            eip_post = alvo.get("postconditions", {}).get("EIP")
            if eip_post is not None:
                addr_hex = hex32(eip_post)
            else:
                # Caso seja um ponteiro direto tipo 0x011d3960
                addr_hex = alvo["gadget"] if alvo["gadget"].lower().startswith("0x") else "0x00000000"

            candidato_direto = {
                "id": f"DIRECT_{alvo['index']:02d}",
                "address": addr_hex,
                "asm": alvo["gadget"],
                "instruction_count_total": 0,
                "instruction_count_body": 0,
                "instructions": [],
                "semantic": {},
                "control_flow": {},
                "_filter": {
                    "target_index": alvo["index"],
                    "distance": 0.0,
                    "details": {
                        "reasons": ["Endereço de API / Ponteiro direto estático"],
                        "warnings": [],
                        "requirements": {}
                    }
                }
            }
            resultado.append(candidato_direto)
            print(f"      {candidato_direto['id']} score=0.0 address={addr_hex} {candidato_direto['asm']}")
            continue  # Pula o restante da busca em catálogo para este alvo
        # ===============================================

        avaliados = []

        for candidato in base:

            score, detalhes = (
                calcular_distancia(
                    candidato,
                    alvo,
                )
            )

            if score > DISTANCIA_MAXIMA:
                continue

            copia = dict(
                candidato
            )

            copia[
                "_filter"
            ] = {
                "target_index":
                    alvo[
                        "index"
                    ],

                "distance":
                    round(
                        score,
                        4,
                    ),

                "details":
                    detalhes,
            }

            avaliados.append(
                copia
            )

        avaliados.sort(
            key=lambda x:
                x[
                    "_filter"
                ][
                    "distance"
                ]
        )

        # ---------------------------------------------------------------------
        # Mantém diversidade.
        # ---------------------------------------------------------------------

        grupos = defaultdict(int)

        selecionados = []

        for candidato in avaliados:

            grupo = chave_diversidade(
                candidato
            )

            if (
                grupos[
                    grupo
                ]
                >=
                MAX_POR_GRUPO
            ):
                continue

            grupos[
                grupo
            ] += 1

            selecionados.append(
                candidato
            )

            if (
                len(
                    selecionados
                )
                >=
                MAX_CANDIDATOS_POR_ALVO
            ):
                break

        resultado.extend(
            selecionados
        )

        print()

        print(
            f"Alvo [{alvo['index']:02d}] "
            f"{alvo['gadget']}"
        )

        print(
            f"    "
            f"Candidatos selecionados: "
            f"{len(selecionados)}"
        )

        for candidato in selecionados:

            print(
                f"      "
                f"{candidato['id']} "
                f"score="
                f"{candidato['_filter']['distance']} "
                f"{candidato['asm']}"
            )

    return resultado


# =============================================================================
# CONSOLIDAÇÃO GLOBAL
# =============================================================================

def consolidar(
    candidatos: List[Dict[str, Any]],
) -> List[Dict[str, Any]]:

    por_endereco = {}

    for candidato in candidatos:

        endereco = candidato[
            "address"
        ]

        if endereco not in por_endereco:

            copia = dict(
                candidato
            )

            copia[
                "_filter"
            ] = {
                "targets": []
            }

            por_endereco[
                endereco
            ] = copia

        filtro = candidato[
            "_filter"
        ]

        por_endereco[
            endereco
        ][
            "_filter"
        ][
            "targets"
        ].append(
            {
                "target_index":
                    filtro[
                        "target_index"
                    ],

                "distance":
                    filtro[
                        "distance"
                    ],

                "details":
                    filtro[
                        "details"
                    ],
            }
        )

    resultado = list(
        por_endereco.values()
    )

    for candidato in resultado:

        targets = candidato[
            "_filter"
        ][
            "targets"
        ]

        targets.sort(
            key=lambda x:
                x["distance"]
        )

        candidato[
            "_filter"
        ][
            "best_distance"
        ] = (
            targets[0][
                "distance"
            ]
            if targets
            else None
        )

    resultado.sort(
        key=lambda x:
            x[
                "_filter"
            ][
                "best_distance"
            ]
    )

    return resultado


# =============================================================================
# ITEM PARA O LLM
# =============================================================================

def criar_item_llm(candidato: Optional[Dict[str, Any]], alvo: Dict[str, Any]) -> Dict[str, Any]:
    if alvo.get("is_direct_address"):
        # Resolve o endereço real: pega da postcondition EIP ou extrai do texto se já for hex
        eip_post = alvo.get("postconditions", {}).get("EIP")
        if eip_post is not None:
            addr_hex = hex32(eip_post)
        else:
            addr_hex = alvo["gadget"] if alvo["gadget"].lower().startswith("0x") else "0x00000000"

        return {
            "target": {
                "index": alvo["index"],
                "gadget": alvo["gadget"],
                "stack_data": {k: hex(v) for k, v in alvo.get("stack_data", {}).items()},
                "postconditions": {k: hex(v) for k, v in alvo.get("postconditions", {}).items()},
                "requirements": {}
            },
            "candidate": {
                "id": f"DIRECT_{alvo['index']:02d}",
                "address": addr_hex,  # <-- Corrigido para usar o endereço em formato hex (ex: 0x7C862144)
                "asm": alvo["gadget"],
                "instruction_count_total": 0,
                "instruction_count_body": 0,
                "instructions": [],
                "semantic": {},
                "control_flow": {}
            },
            "ranking": {
                "distance": 0.0,
                "reasons": ["Endereço estático / Ponteiro direto genérico"],
                "warnings": []
            }
        }

    filtro = candidato.get(
        "_filter",
        {}
    )

    details = filtro.get(
        "details",
        {}
    )

    return {
        # =====================================================================
        # O que o LLM está tentando substituir.
        # =====================================================================

        "target": {
            "index":
                alvo[
                    "index"
                ],

            "gadget":
                alvo[
                    "gadget"
                ],

            "stack_data":
                {
                    reg:
                        hex(valor)
                    for reg, valor
                    in alvo.get(
                        "stack_data",
                        {}
                    ).items()
                },

            "postconditions":
                {
                    reg:
                        hex(valor)
                    for reg, valor
                    in alvo.get(
                        "postconditions",
                        {}
                    ).items()
                },

            "requirements":
                details.get(
                    "requirements",
                    {}
                ),
        },

        # =====================================================================
        # Gadget candidato.
        # =====================================================================

        "candidate": {
            "id":
                candidato[
                    "id"
                ],

            "address":
                candidato[
                    "address"
                ],

            # Assembly original completo.
            "asm":
                candidato[
                    "asm"
                ],

            "instruction_count_total":
                candidato[
                    "instruction_count_total"
                ],

            "instruction_count_body":
                candidato[
                    "instruction_count_body"
                ],

            # TODAS as instruções preservadas.
            "instructions":
                candidato[
                    "instructions"
                ],

            "semantic":
                candidato[
                    "semantic"
                ],

            "control_flow":
                candidato[
                    "control_flow"
                ],
        },

        # =====================================================================
        # Ranking.
        # =====================================================================

        "ranking": {
            "distance":
                filtro.get(
                    "distance"
                ),

            "reasons":
                details.get(
                    "reasons",
                    []
                ),

            "warnings":
                details.get(
                    "warnings",
                    []
                ),

            "details":
                details,
        },
    }


# =============================================================================
# ARQUIVOS POR ETAPA
# =============================================================================

def salvar_candidatos_por_etapa(
    candidatos: List[Dict[str, Any]],
    alvos: List[Dict[str, Any]],
) -> None:

    DIRETORIO_CANDIDATOS_POR_ETAPA.mkdir(
        parents=True,
        exist_ok=True
    )

    # -------------------------------------------------------------------------
    # Indexa os alvos.
    # -------------------------------------------------------------------------

    alvos_por_indice = {
        alvo[
            "index"
        ]: alvo
        for alvo in alvos
    }

    # -------------------------------------------------------------------------
    # Agrupa candidatos.
    # -------------------------------------------------------------------------

    candidatos_por_etapa = defaultdict(
        list
    )

    for candidato in candidatos:

        filtro = candidato.get(
            "_filter",
            {}
        )

        indice = filtro.get(
            "target_index"
        )

        if indice is None:
            continue

        candidatos_por_etapa[
            indice
        ].append(
            candidato
        )

    # -------------------------------------------------------------------------
    # Gera arquivo separado.
    # -------------------------------------------------------------------------

    for indice, alvo in sorted(
        alvos_por_indice.items()
    ):

        etapa_candidatos = (
            candidatos_por_etapa.get(
                indice,
                []
            )
        )

        etapa_candidatos.sort(
            key=lambda x:
                x[
                    "_filter"
                ][
                    "distance"
                ]
        )

        caminho = (
            DIRETORIO_CANDIDATOS_POR_ETAPA
            /
            f"etapa_{indice:02d}.jsonl"
        )

        with open(
            caminho,
            "w",
            encoding="utf-8",
        ) as f:

            for candidato in (
                etapa_candidatos
            ):

                item = criar_item_llm(
                    candidato,
                    alvo,
                )

                f.write(
                    json.dumps(
                        item,
                        ensure_ascii=False,
                        separators=(",", ":"),
                    )
                    + "\n"
                )

        print(
            f"[OK] Etapa "
            f"[{indice:02d}] -> "
            f"{len(etapa_candidatos)} "
            f"candidatos -> "
            f"{caminho.name}"
        )


# =============================================================================
# ARQUIVO GLOBAL PARA O LLM
# =============================================================================

def salvar_arquivo_global(
    candidatos: List[Dict[str, Any]],
    alvos: List[Dict[str, Any]],
) -> None:

    alvos_por_indice = {
        alvo[
            "index"
        ]: alvo
        for alvo in alvos
    }

    with open(
        ARQUIVO_CANDIDATOS_GLOBAL,
        "w",
        encoding="utf-8",
    ) as f:

        for candidato in candidatos:

            targets = (
                candidato.get(
                    "_filter",
                    {}
                ).get(
                    "targets",
                    []
                )
            )

            # Um candidato pode pertencer a mais de uma etapa.
            for target_info in targets:

                indice = (
                    target_info[
                        "target_index"
                    ]
                )

                alvo = (
                    alvos_por_indice.get(
                        indice
                    )
                )

                if alvo is None:
                    continue

                # Reconstrói temporariamente o formato de filtro
                # para gerar a entrada específica daquela etapa.
                copia = dict(
                    candidato
                )

                copia[
                    "_filter"
                ] = {
                    "target_index":
                        indice,

                    "distance":
                        target_info[
                            "distance"
                        ],

                    "details":
                        target_info[
                            "details"
                        ],
                }

                item = criar_item_llm(
                    copia,
                    alvo,
                )

                f.write(
                    json.dumps(
                        item,
                        ensure_ascii=False,
                        separators=(",", ":"),
                    )
                    + "\n"
                )

    print()
    print(
        "[OK] Arquivo global:"
    )

    print(
        ARQUIVO_CANDIDATOS_GLOBAL
    )


# =============================================================================
# MAIN
# =============================================================================

def main():

    print(
        "======================================================"
    )

    print(
        "CATÁLOGO + FLUXO DE VALOR + FILTRO POR ETAPA"
    )

    print(
        "======================================================"
    )

    # =========================================================================
    # ETAPA 1
    # =========================================================================

    gerar_catalogo()

    # =========================================================================
    # ETAPA 2
    # =========================================================================

    catalogo = carregar_jsonl(
        ARQUIVO_CATALOGO
    )

    print()
    print(
        f"[*] Registros carregados: "
        f"{len(catalogo)}"
    )

    # =========================================================================
    # ETAPA 3
    # =========================================================================

    etapas = parsear_cadeia(
        ARQUIVO_CADEIA_ALVO
    )

    print()
    print(
        f"[*] Etapas da cadeia: "
        f"{len(etapas)}"
    )

    if not etapas:

        raise RuntimeError(
            "Nenhuma etapa encontrada "
            "na cadeia-alvo."
        )

    # =========================================================================
    # ETAPA 4
    # =========================================================================

    alvos = []

    for etapa in etapas:

        perfil = criar_requisitos_alvo(
            etapa
        )

        alvo = {
            "index":
                etapa[
                    "index"
                ],

            "gadget":
                etapa[
                    "gadget"
                ],

            "is_direct_address":  
                etapa.get("is_direct_address", False),

            "stack_data":
                etapa[
                    "stack_data"
                ],

            "postconditions":
                etapa[
                    "postconditions"
                ],

            "requirements":
                perfil[
                    "requirements"
                ],

            "semantic":
                perfil[
                    "semantic"
                ],

            "length":
                perfil[
                    "length"
                ],

            "body_length":
                perfil[
                    "body_length"
                ],

            "mnemonics":
                perfil[
                    "mnemonics"
                ],

            "transformations":
                perfil[
                    "transformations"
                ],
        }

        alvos.append(
            alvo
        )

    # =========================================================================
    # ETAPA 5
    # =========================================================================

    candidatos = selecionar_candidatos(
        catalogo,
        alvos,
    )

    print()
    print(
        f"[*] Candidatos antes da consolidação: "
        f"{len(candidatos)}"
    )

    # =========================================================================
    # ETAPA 6
    # =========================================================================

    candidatos = consolidar(
        candidatos
    )

    print(
        f"[*] Candidatos únicos globais: "
        f"{len(candidatos)}"
    )

    # =========================================================================
    # ETAPA 7
    #
    # Arquivos específicos por etapa.
    # =========================================================================

    salvar_candidatos_por_etapa(
        candidatos,
        alvos,
    )

    # =========================================================================
    # ETAPA 8
    #
    # Arquivo global.
    # =========================================================================

    salvar_arquivo_global(
        candidatos,
        alvos,
    )

    # =========================================================================
    # ESTATÍSTICAS
    # =========================================================================

    print()
    print(
        "========== ESTATÍSTICAS =========="
    )

    distribuicao = defaultdict(
        int
    )

    for candidato in candidatos:

        tamanho = candidato[
            "instruction_count_total"
        ]

        distribuicao[
            tamanho
        ] += 1

    for tamanho, quantidade in sorted(
        distribuicao.items()
    ):

        print(
            f"{tamanho:2d} instruções: "
            f"{quantidade}"
        )

    print()
    print(
        "======================================================"
    )

    print(
        "CONCLUÍDO"
    )

    print(
        "======================================================"
    )


if __name__ == "__main__":

    multiprocessing.freeze_support()

    main()