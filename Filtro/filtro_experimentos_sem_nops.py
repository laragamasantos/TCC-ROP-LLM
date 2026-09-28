import json
import multiprocessing
import random
import re
from collections import defaultdict
from concurrent.futures import ProcessPoolExecutor
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Dict, List, Optional, Set, Tuple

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
# Configuração de arquivos
# =============================================================================

ARQUIVO_GADGETS_BRUTO = Path("todos_gadgets_depth5.txt")
ARQUIVO_CADEIA_ALVO = Path("cadeia_alvo_virtualprotect.txt")
ARQUIVO_CATALOGO = Path("catalogo_semantico.jsonl")
ARQUIVO_CANDIDATOS_GLOBAL = Path("candidatos_llm_virtualprotect.jsonl")
DIRETORIO_CANDIDATOS_POR_ETAPA = Path("candidatos_por_etapa")


# =============================================================================
# Configuração do emulador e do filtro
# =============================================================================

CODE_BASE = 0x00400000
STACK_BASE = 0x00100000
PAGE_SIZE = 0x4000

MAX_INSTRUCOES_EMULACAO = 100
NUM_ESTADOS_TESTE = 5

MAX_CANDIDATOS_POR_ALVO = 15
MAX_POR_GRUPO = 3
DISTANCIA_MAXIMA = 15.0
MIN_INSTRUCOES_GADGET_LONGO = 3
SEMENTE_TESTE_K = 88
PERCENTUAIS_TESTE_K = (0, 20, 40, 60, 80, 100)


@dataclass(frozen=True)
class PesosDistancia:
    """Pesos e limites usados no cálculo da distância semântica.

    Todos os valores abaixo reproduzem os números usados pela implementação
    anterior. Alterar esta configuração permite experimentar com o ranking sem
    modificar a lógica de :func:`calcular_distancia`.

    Valores positivos aumentam a distância (penalidades). Valores de bônus
    também são armazenados como números positivos e subtraídos explicitamente
    no cálculo, deixando a intenção de cada parâmetro mais clara.
    """

    # Comparação de expressões simbólicas
    expressao_mesma_transformacao_unaria: float = 1.0
    expressao_mesma_operacao_binaria: float = 1.5
    expressao_mesma_origem: float = 2.0
    expressao_origem_concreta_compativel: float = 2.0
    expressao_origem_incompativel: float = 4.0

    # Fluxo de valores e fontes concretas
    fluxo_valor_ausente: float = 6.0
    bonus_constante_direta: float = 2.0
    bonus_valor_via_stack: float = 1.0

    # Efeitos colaterais em registradores
    registradores_extras_base: float = 0.25
    registradores_extras_por_reg: float = 0.15
    registradores_extras_max: float = 1.0

    # Transformações semânticas em comum
    bonus_transformacao_comum_por_item: float = 0.75
    bonus_transformacao_comum_max: float = 2.5

    # Compatibilidade com a pilha
    bonus_leitura_stack: float = 1.5
    penalidade_leitura_stack_ausente: float = 1.5
    bonus_escrita_stack: float = 1.0
    penalidade_escrita_stack_ausente: float = 1.5

    # PUSHAD
    bonus_pushad: float = 1.5
    penalidade_pushad_ausente: float = 2.0

    # Memória e controle de fluxo
    penalidade_memory_read_incompativel: float = 1.5
    penalidade_eip_ausente: float = 3.0

    # Comprimento do gadget
    comprimento_por_instrucao: float = 0.2
    comprimento_max: float = 1.5

    # RET imediato
    ret_immediate_por_unidade: float = 1.0 / 16.0
    ret_immediate_max: float = 2.0

    # Instruções não modeladas simbolicamente
    instrucao_desconhecida_por_item: float = 0.5
    instrucao_desconhecida_max: float = 2.0


# Para alterar o comportamento do ranking, concentre as mudanças aqui.
# Exemplo para remover a penalização por comprimento:
# PESOS_DISTANCIA = PesosDistancia(
#     comprimento_por_instrucao=0.0,
#     comprimento_max=0.0,
# )
PESOS_DISTANCIA = PesosDistancia()


# =============================================================================
# Registradores e flags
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

FLAGS = {
    "CF": 0x00000001,
    "PF": 0x00000004,
    "AF": 0x00000010,
    "ZF": 0x00000040,
    "SF": 0x00000080,
    "OF": 0x00000800,
}


# =============================================================================
# Estados concretos usados na validação dinâmica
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


_ks_engine = None

# -----------------------------------------------------------------------------
# Keystone e normalização de assembly
# -----------------------------------------------------------------------------
def get_keystone_engine():
    global _ks_engine
    if _ks_engine is None:
        _ks_engine = keystone.Ks(keystone.KS_ARCH_X86, keystone.KS_MODE_32)
    return _ks_engine


def normalizar_assembly(texto: str) -> str:
    texto = texto.strip()
    for prefixo in ('DWORD PTR DS:', 'DWORD PTR SS:', 'DWORD PTR FS:', 'DWORD PTR GS:'):
        texto = texto.replace(prefixo, 'DWORD PTR ')
    texto = re.sub(r'\s+', ' ', texto)
    texto = re.sub(r'\s*;\s*', '; ', texto)
    return texto.strip()


def separar_instrucoes(assembly: str) -> List[str]:
    return [
        x.strip()
        for x in normalizar_assembly(assembly).split(';')
        if x.strip()
    ]


def parsear_linha_gadget(linha: str) -> Optional[Tuple[str, str]]:
    linha = linha.strip()
    if not linha or ':' not in linha:
        return None
    endereco, assembly = linha.split(':', 1)
    endereco = endereco.strip()
    assembly = normalizar_assembly(assembly)
    if not endereco or not assembly:
        return None
    return (endereco, assembly)


def classificar_terminador(instrucao: str) -> Tuple[str, int]:
    texto = instrucao.lower().strip()
    match = re.fullmatch(r'ret(?:n)?(?:\s+(.+))?', texto)
    if match:
        argumento = match.group(1)
        if argumento is None:
            return ('ret', 0)
        try:
            return ('ret', int(argumento, 0))
        except ValueError:
            return ('ret', 0)
    match = re.fullmatch(r'retf(?:\s+(.+))?', texto)
    if match:
        argumento = match.group(1)
        if argumento is None:
            return ('retf', 0)
        try:
            return ('retf', int(argumento, 0))
        except ValueError:
            return ('retf', 0)
    return ('none', 0)


def eh_ret(instrucao: str) -> bool:
    tipo, _ = classificar_terminador(instrucao)
    return tipo == 'ret'


def possui_controle_nao_suportado(instrucoes: List[str]) -> bool:
    if not instrucoes:
        return True
    for instrucao in instrucoes[:-1]:
        if re.search(
            r'\b(?:jmp|call|j[a-z]+|loop|loope|loopne|syscall|sysenter|int|iret|iretd|retf)\b',
            instrucao,
            flags=re.IGNORECASE,
        ):
            return True
    return False


def montar_gadget(assembly: str) -> Tuple[bytes, List[int]]:
    instrucoes = separar_instrucoes(assembly)
    if not instrucoes:
        raise ValueError('Gadget vazio.')
    ks = get_keystone_engine()
    codigo = bytearray()
    offsets = []
    for instrucao in instrucoes:
        offsets.append(len(codigo))
        opcodes, _ = ks.asm(instrucao)
        if not opcodes:
            raise ValueError(f'Falha ao montar: {instrucao}')
        codigo.extend(opcodes)
    return (bytes(codigo), offsets)


def hex32(value: int) -> str:
    return f'0x{value & 0xFFFFFFFF:08x}'

# -----------------------------------------------------------------------------
# Emulação concreta e observação de estado
# -----------------------------------------------------------------------------
# Os hooks abaixo apenas observam/normalizam a execução no Unicorn; a lógica de
# classificação continua idêntica à versão anterior.
def capturar_estado(mu: Uc) -> Dict[str, int]:
    return {
        nome: int(mu.reg_read(constante)) & 0xFFFFFFFF
        for nome, constante in REGISTRADORES.items()
    }


def descobrir_flags_alteradas(antes: int, depois: int) -> Set[str]:
    resultado = set()
    for nome, mascara in FLAGS.items():
        if bool(antes & mascara) != bool(depois & mascara):
            resultado.add(nome)
    return resultado


def hook_memoria_nao_mapeada(mu, acesso, endereco, tamanho, valor, user_data):
    pagina = endereco & ~(PAGE_SIZE - 1)
    try:
        mu.mem_map(pagina, PAGE_SIZE, UC_PROT_ALL)
        if acesso == UC_MEM_READ_UNMAPPED:
            mu.mem_write(pagina, b'\xaa' * PAGE_SIZE)
        elif acesso == UC_MEM_WRITE_UNMAPPED:
            mu.mem_write(pagina, b'\x00' * PAGE_SIZE)
        return True
    except UcError:
        return False


def hook_memoria(mu, acesso, endereco, tamanho, valor, user_data):
    eventos = user_data['memory_events']
    if len(eventos) >= 200:
        return
    if acesso == UC_MEM_READ:
        eventos.append(
            {
                'type': 'READ',
                'address': hex(endereco & 0xFFFFFFFF),
                'size': int(tamanho),
                'is_stack': STACK_BASE <= endereco < STACK_BASE + PAGE_SIZE,
            }
        )
    elif acesso == UC_MEM_WRITE:
        eventos.append(
            {
                'type': 'WRITE',
                'address': hex(endereco & 0xFFFFFFFF),
                'size': int(tamanho),
                'is_stack': STACK_BASE <= endereco < STACK_BASE + PAGE_SIZE,
            }
        )


def hook_codigo(mu, endereco, tamanho, user_data):
    info = user_data['ret_addresses'].get(endereco)
    if info is None:
        return
    immediate = info['immediate']
    esp_antes = mu.reg_read(UC_X86_REG_ESP)
    esp_depois = esp_antes + 4 + immediate & 0xFFFFFFFF
    mu.reg_write(UC_X86_REG_ESP, esp_depois)
    user_data['terminated'] = True
    user_data['termination'] = {
        'type': 'RET',
        'immediate': immediate,
        'eip_source': 'STACK',
        'esp_before': hex(esp_antes),
        'esp_after': hex(esp_depois),
    }
    mu.emu_stop()


def inicializar_stack(mu: Uc, esp: int):
    for i in range(256):
        endereco = esp + i * 4
        valor = 0xA0000000 + i & 0xFFFFFFFF
        mu.mem_write(endereco, valor.to_bytes(4, 'little'))


def executar_teste(
    opcodes: bytes,
    offsets: List[int],
    instrucoes: List[str],
    estado_regs: Dict[str, int],
) -> Dict[str, Any]:
    resultado = {
        'status': 'error',
        'estado_inicial': {},
        'estado_final': {},
        'memory_events': [],
        'flags_changed': [],
        'terminated_at_ret': False,
        'termination': None,
        'error': None,
    }
    try:
        mu = Uc(UC_ARCH_X86, UC_MODE_32)
        mu.mem_map(CODE_BASE, PAGE_SIZE, UC_PROT_ALL)
        mu.mem_map(STACK_BASE, PAGE_SIZE, UC_PROT_ALL)
        mu.mem_write(CODE_BASE, opcodes)
        esp = STACK_BASE + PAGE_SIZE // 2
        mu.reg_write(UC_X86_REG_ESP, esp)
        inicializar_stack(mu, esp)
        for nome, valor in estado_regs.items():
            mu.reg_write(REGISTRADORES[nome], valor)
        estado_inicial = capturar_estado(mu)
        contexto = {
            'memory_events': [],
            'terminated': False,
            'termination': None,
            'ret_addresses': {},
        }
        tipo_ret, immediate = classificar_terminador(instrucoes[-1])
        if tipo_ret != 'ret':
            resultado['status'] = 'invalid_terminator'
            return resultado
        endereco_ret = CODE_BASE + offsets[-1]
        contexto['ret_addresses'][endereco_ret] = {'immediate': immediate}
        mu.hook_add(UC_HOOK_CODE, hook_codigo, contexto)
        mu.hook_add(UC_HOOK_MEM_READ_UNMAPPED | UC_HOOK_MEM_WRITE_UNMAPPED, hook_memoria_nao_mapeada)
        mu.hook_add(UC_HOOK_MEM_READ | UC_HOOK_MEM_WRITE, hook_memoria, contexto)
        mu.emu_start(CODE_BASE, CODE_BASE + len(opcodes), count=MAX_INSTRUCOES_EMULACAO)
        estado_final = capturar_estado(mu)
        resultado['estado_inicial'] = estado_inicial
        resultado['estado_final'] = estado_final
        resultado['memory_events'] = contexto['memory_events']
        resultado['terminated_at_ret'] = contexto['terminated']
        resultado['termination'] = contexto['termination']
        resultado['flags_changed'] = sorted(descobrir_flags_alteradas(estado_inicial['EFLAGS'], estado_final['EFLAGS']))
        if contexto['terminated']:
            resultado['status'] = 'success'
        else:
            resultado['status'] = 'execution_error'
            resultado['error'] = 'RET não alcançado.'
    except UcError as exc:
        resultado['status'] = 'execution_error'
        resultado['error'] = str(exc)
    except Exception as exc:
        resultado['status'] = 'internal_error'
        resultado['error'] = repr(exc)
    return resultado

# -----------------------------------------------------------------------------
# Modelo simbólico
# -----------------------------------------------------------------------------
def expr_reg(reg: str) -> Tuple:
    return ('REG', reg)


def expr_const(valor: int) -> Tuple:
    return ('CONST', valor & 0xFFFFFFFF)


def expr_stack(indice: int) -> Tuple:
    return ('STACK', indice)


def expr_mem(endereco: Tuple) -> Tuple:
    return ('MEM', endereco)


def expr_unary(op: str, valor: Tuple) -> Tuple:
    return ('UNARY', op, valor)


def expr_binary(op: str, esquerda: Tuple, direita: Tuple) -> Tuple:
    return ('BINARY', op, esquerda, direita)


def expr_unknown(motivo: str) -> Tuple:
    return ('UNKNOWN', motivo)


def expr_to_string(expr: Tuple) -> str:
    if not expr:
        return 'UNKNOWN'
    tipo = expr[0]
    if tipo == 'REG':
        return expr[1]
    if tipo == 'CONST':
        return hex(expr[1])
    if tipo == 'STACK':
        return f'STACK[{expr[1]}]'
    if tipo == 'MEM':
        return 'MEM[' + expr_to_string(expr[1]) + ']'
    if tipo == 'UNARY':
        return f'{expr[1]}({expr_to_string(expr[2])})'
    if tipo == 'BINARY':
        return '(' + expr_to_string(expr[2]) + f' {expr[1]} ' + expr_to_string(expr[3]) + ')'
    return 'UNKNOWN'


def canonicalizar_expr(expr: Tuple) -> Tuple:
    if not expr:
        return ('UNKNOWN', 'EMPTY')
    tipo = expr[0]
    if tipo in {'REG', 'CONST', 'STACK', 'UNKNOWN'}:
        return expr
    if tipo == 'MEM':
        return ('MEM', canonicalizar_expr(expr[1]))
    if tipo == 'UNARY':
        return ('UNARY', expr[1], canonicalizar_expr(expr[2]))
    if tipo == 'BINARY':
        op = expr[1]
        esquerda = canonicalizar_expr(expr[2])
        direita = canonicalizar_expr(expr[3])
        if op in {'ADD', 'XOR', 'OR', 'AND'}:
            if repr(esquerda) > repr(direita):
                esquerda, direita = (direita, esquerda)
        return ('BINARY', op, esquerda, direita)
    return ('UNKNOWN', 'UNSUPPORTED')


def classificar_origem(expr: Tuple) -> str:
    if not expr:
        return 'UNKNOWN'
    tipo = expr[0]
    if tipo == 'STACK':
        return 'STACK'
    if tipo == 'REG':
        return f'REGISTER:{expr[1]}'
    if tipo == 'CONST':
        return 'CONSTANT'
    if tipo == 'MEM':
        return 'MEMORY'
    if tipo == 'UNARY':
        return 'ARITHMETIC'
    if tipo == 'BINARY':
        return 'ARITHMETIC'
    return 'UNKNOWN'


def normalizar_registro(reg: str) -> Optional[str]:
    reg = reg.strip().upper()
    if reg in REGISTRADORES_GERAIS:
        return reg
    return SUBREGISTRADORES.get(reg)


def descobrir_registradores(assembly: str) -> Set[str]:
    texto = assembly.upper()
    encontrados = set()
    for reg in REGISTRADORES_GERAIS:
        if re.search(f'\\b{reg}\\b', texto):
            encontrados.add(reg)
    for subreg, base in SUBREGISTRADORES.items():
        if re.search(f'\\b{subreg}\\b', texto):
            encontrados.add(base)
    return encontrados


def extrair_constantes(assembly: str) -> Set[int]:
    resultado = set()
    for token in re.findall('0x[0-9A-Fa-f]+|\\b\\d+\\b', assembly):
        try:
            resultado.add(int(token, 0) & 0xFFFFFFFF)
        except ValueError:
            pass
    return resultado


def limpar_operando(operand: str) -> str:
    operand = operand.strip()
    for prefixo in ('DWORD PTR ', 'WORD PTR ', 'BYTE PTR ', 'DS:', 'SS:', 'FS:', 'GS:'):
        operand = operand.replace(prefixo, '')
    return operand.strip()


def parsear_constante(texto: str) -> Optional[int]:
    try:
        return int(texto.strip(), 0) & 0xFFFFFFFF
    except ValueError:
        return None


def operand_to_expr(operand: str, estado: Dict[str, Tuple]) -> Tuple:
    operand = limpar_operando(operand)
    reg = normalizar_registro(operand)
    if reg:
        return estado.get(reg, expr_reg(reg))
    constante = parsear_constante(operand)
    if constante is not None:
        return expr_const(constante)
    match = re.fullmatch('\\[\\s*([A-Za-z0-9]+)\\s*\\]', operand)
    if match:
        reg = normalizar_registro(match.group(1))
        if reg:
            return expr_mem(estado.get(reg, expr_reg(reg)))
    match = re.fullmatch('\\[\\s*([A-Za-z0-9]+)\\s*([+-])\\s*(0x[0-9A-Fa-f]+|\\d+)\\s*\\]', operand)
    if match:
        reg = normalizar_registro(match.group(1))
        if reg:
            valor = int(match.group(3), 0)
            if match.group(2) == '-':
                valor = -valor
            return expr_mem(expr_binary('ADD', estado.get(reg, expr_reg(reg)), expr_const(valor)))
    return expr_unknown(operand)


def descobrir_mnemonicos(instrucoes: List[str]) -> List[str]:
    resultado = []
    for instrucao in instrucoes:
        match = re.match('([a-z][a-z0-9]*)', instrucao.lower())
        if match:
            resultado.append(match.group(1).upper())
    return resultado


def executar_simbolicamente(instrucoes: List[str]) -> Dict[str, Any]:
    estado = {reg: expr_reg(reg) for reg in REGISTRADORES_GERAIS}
    stack = []
    stack_counter = 0
    value_flow = {}
    transformations = set()
    memory_read = False
    memory_write = False
    stack_read = False
    stack_write = False
    eip_expression = expr_unknown('NOT_SET')
    unknown_instructions = []

    def processar_pushad():
        nonlocal stack
        nonlocal stack_write
        original_esp = expr_reg('ESP_OLD')
        valores = [estado['EDI'], estado['ESI'], estado['EBP'], original_esp, estado['EBX'], estado['EDX'], estado['ECX'], estado['EAX']]
        stack = valores + stack
        stack_write = True
        transformations.add('PUSHAD')
    for instrucao in instrucoes:
        texto = instrucao.lower().strip()
        match = re.fullmatch('pop\\s+(.+)', texto)
        if match:
            destino = normalizar_registro(match.group(1))
            if destino:
                if stack:
                    valor = stack.pop(0)
                else:
                    valor = expr_stack(stack_counter)
                    stack_counter += 1
                estado[destino] = valor
                value_flow[destino] = valor
                stack_read = True
                transformations.add('STACK_TO_REGISTER')
                continue
        if re.fullmatch(r'pusha[d|l]?', texto):
            processar_pushad()
            continue
        match = re.fullmatch('push\\s+(.+)', texto)
        if match:
            valor = operand_to_expr(match.group(1), estado)
            stack.insert(0, valor)
            stack_write = True
            transformations.add('REGISTER_TO_STACK')
            continue
        match = re.fullmatch('xchg\\s+([^,]+),\\s*(.+)', texto)
        if match:
            a = normalizar_registro(match.group(1))
            b = normalizar_registro(match.group(2))
            if a and b:
                antigo_a = estado[a]
                antigo_b = estado[b]
                estado[a] = antigo_b
                estado[b] = antigo_a
                value_flow[a] = antigo_b
                value_flow[b] = antigo_a
                transformations.add('REGISTER_SWAP')
                continue
        match = re.fullmatch('mov\\s+([^,]+),\\s*(.+)', texto)
        if match:
            destino = normalizar_registro(match.group(1))
            origem_texto = match.group(2)
            if destino:
                origem = operand_to_expr(origem_texto, estado)
                if '[' in origem_texto:
                    memory_read = True
                estado[destino] = origem
                value_flow[destino] = origem
                tipo_origem = origem[0]
                if tipo_origem == 'REG':
                    transformations.add('REGISTER_TRANSFER')
                elif tipo_origem == 'MEM':
                    transformations.add('MEMORY_TO_REGISTER')
                elif tipo_origem == 'CONST':
                    transformations.add('CONSTANT_TO_REGISTER')
                continue
            if '[' in match.group(1):
                memory_write = True
                transformations.add('REGISTER_TO_MEMORY')
            continue
        match = re.fullmatch('lea\\s+([^,]+),\\s*(.+)', texto)
        if match:
            destino = normalizar_registro(match.group(1))
            if destino:
                origem = operand_to_expr(match.group(2), estado)
                novo = expr_unary('LEA', origem)
                estado[destino] = novo
                value_flow[destino] = novo
                transformations.add('LEA')
                continue
        match = re.fullmatch('neg\\s+(.+)', texto)
        if match:
            destino = normalizar_registro(match.group(1))
            if destino:
                novo = expr_unary('NEG', estado[destino])
                estado[destino] = novo
                value_flow[destino] = novo
                transformations.add('NEGATE')
                continue
        match = re.fullmatch('inc\\s+(.+)', texto)
        if match:
            destino = normalizar_registro(match.group(1))
            if destino:
                novo = expr_binary('ADD', estado[destino], expr_const(1))
                estado[destino] = novo
                value_flow[destino] = novo
                transformations.add('INC')
                continue
        match = re.fullmatch('dec\\s+(.+)', texto)
        if match:
            destino = normalizar_registro(match.group(1))
            if destino:
                novo = expr_binary('SUB', estado[destino], expr_const(1))
                estado[destino] = novo
                value_flow[destino] = novo
                transformations.add('DEC')
                continue
        match = re.fullmatch('xor\\s+([^,]+),\\s*(.+)', texto)
        if match:
            destino = normalizar_registro(match.group(1))
            origem = operand_to_expr(match.group(2), estado)
            if destino:
                if origem[0] == 'REG' and origem[1] == destino:
                    novo = expr_const(0)
                    transformations.add('CLEAR')
                else:
                    novo = expr_binary('XOR', estado[destino], origem)
                    transformations.add('LOGIC_XOR')
                estado[destino] = novo
                value_flow[destino] = novo
                continue
        match = re.fullmatch('(add|sub|adc|sbb)\\s+([^,]+),\\s*(.+)', texto)
        if match:
            operacao = match.group(1).upper()
            destino = normalizar_registro(match.group(2))
            origem = operand_to_expr(match.group(3), estado)
            if destino:
                novo = expr_binary(operacao, estado[destino], origem)
                estado[destino] = novo
                value_flow[destino] = novo
                transformations.add(operacao)
                continue
        match = re.fullmatch('(and|or)\\s+([^,]+),\\s*(.+)', texto)
        if match:
            operacao = match.group(1).upper()
            destino = normalizar_registro(match.group(2))
            origem = operand_to_expr(match.group(3), estado)
            if destino:
                novo = expr_binary(operacao, estado[destino], origem)
                estado[destino] = novo
                value_flow[destino] = novo
                transformations.add(operacao)
                continue
        tipo_ret, _ = classificar_terminador(instrucao)
        if tipo_ret == 'ret':
            if stack:
                eip_expression = stack.pop(0)
            else:
                eip_expression = expr_stack(stack_counter)
                stack_counter += 1
            continue
        if texto == 'nop':
            continue
        unknown_instructions.append(instrucao)
    return {'value_flow': {reg: canonicalizar_expr(expr) for reg, expr in value_flow.items()}, 'eip_expression': canonicalizar_expr(eip_expression), 'transformations': sorted(transformations), 'memory_read': memory_read, 'memory_write': memory_write, 'stack_read': stack_read, 'stack_write': stack_write, 'unknown_instructions': unknown_instructions}

# -----------------------------------------------------------------------------
# Construção do catálogo semântico
# -----------------------------------------------------------------------------
def analisar_gadget(endereco: str, assembly: str, numero_linha: int) -> Dict[str, Any]:
    instrucoes = separar_instrucoes(assembly)
    registro = {'id': f'G{numero_linha:07d}', 'source_line': numero_linha, 'address': endereco, 'asm': assembly, 'instruction_count_total': len(instrucoes), 'instruction_count_body': max(len(instrucoes) - 1, 0), 'instructions': [{'index': i + 1, 'asm': instrucao, 'is_terminator': i == len(instrucoes) - 1 and eh_ret(instrucao)} for i, instrucao in enumerate(instrucoes)]}
    if not instrucoes:
        registro['status'] = 'empty'
        return registro
    if possui_controle_nao_suportado(instrucoes):
        registro['status'] = 'unsupported_control_flow'
        return registro
    tipo_ret, ret_imm = classificar_terminador(instrucoes[-1])
    if tipo_ret == 'retf':
        registro['status'] = 'unsupported_terminator'
        return registro
    if tipo_ret != 'ret':
        registro['status'] = 'missing_ret'
        return registro
    try:
        opcodes, offsets = montar_gadget(assembly)
    except Exception as exc:
        registro['status'] = 'assembly_error'
        registro['error'] = repr(exc)
        return registro
    execucoes = []
    for estado in ESTADOS_TESTE[:NUM_ESTADOS_TESTE]:
        execucoes.append(executar_teste(opcodes, offsets, instrucoes, estado))
    sucessos = [x for x in execucoes if x['status'] == 'success']
    if len(sucessos) == len(execucoes):
        registro['status'] = 'success'
    elif sucessos:
        registro['status'] = 'partial_execution_error'
    else:
        registro['status'] = 'execution_error'
    changed = set()
    preserved = set()
    flags_changed = set()
    stack_deltas = []
    memory_events = []
    for execucao in execucoes:
        ei = execucao.get('estado_inicial', {})
        ef = execucao.get('estado_final', {})
        if ei and ef:
            for reg in REGISTRADORES_GERAIS:
                if ei.get(reg) != ef.get(reg):
                    changed.add(reg)
                else:
                    preserved.add(reg)
            if 'ESP' in ei and 'ESP' in ef:
                stack_deltas.append(ef['ESP'] - ei['ESP'] & 0xFFFFFFFF)
        flags_changed.update(execucao.get('flags_changed', []))
        memory_events.extend(execucao.get('memory_events', []))
    stack_delta = stack_deltas[0] if stack_deltas and len(set(stack_deltas)) == 1 else None
    stack_read = any((e['type'] == 'READ' and e['is_stack'] for e in memory_events))
    stack_write = any((e['type'] == 'WRITE' and e['is_stack'] for e in memory_events))
    memory_read = any((e['type'] == 'READ' and (not e['is_stack']) for e in memory_events))
    memory_write = any((e['type'] == 'WRITE' and (not e['is_stack']) for e in memory_events))
    simbolico = executar_simbolicamente(instrucoes)
    mnemonicos = descobrir_mnemonicos(instrucoes)
    semantic = {'length': len(instrucoes), 'body_length': len(instrucoes) - 1, 'mnemonics': mnemonicos, 'mnemonic_set': sorted(set(mnemonicos)), 'transformations': simbolico['transformations'], 'registers_referenced': sorted(descobrir_registradores(assembly)), 'registers_changed': sorted(changed - {'ESP'}), 'registers_preserved': sorted(preserved - {'ESP'}), 'flags_changed': sorted(flags_changed), 'stack_read': stack_read or simbolico['stack_read'], 'stack_write': stack_write or simbolico['stack_write'], 'memory_read': memory_read or simbolico['memory_read'], 'memory_write': memory_write or simbolico['memory_write'], 'stack_delta': stack_delta, 'pop_count': mnemonicos.count('POP'), 'push_count': mnemonicos.count('PUSH'), 'pushad_count': mnemonicos.count('PUSHAD'), 'xchg_count': mnemonicos.count('XCHG'), 'ret_immediate': ret_imm, 'constants': sorted(extrair_constantes(assembly)), 'value_flow': {reg: expr_to_string(expr) for reg, expr in simbolico['value_flow'].items()}, 'value_flow_structured': {reg: list(expr) for reg, expr in simbolico['value_flow'].items()}, 'unknown_instructions': simbolico['unknown_instructions']}
    registro['semantic'] = semantic
    registro['control_flow'] = {'terminator': 'RET', 'ret_immediate': ret_imm, 'eip_source': classificar_origem(simbolico['eip_expression']), 'eip_expression': expr_to_string(simbolico['eip_expression']), 'eip_expression_structured': list(simbolico['eip_expression']), 'pushad': 'PUSHAD' in mnemonicos, 'has_stack_write_before_ret': stack_write or simbolico['stack_write']}
    registro['validation'] = {'tests_total': len(execucoes), 'tests_successful': len(sucessos), 'all_tests_reached_ret': len(sucessos) == len(execucoes)}
    return registro


def processar_linha(tarefa: Tuple[int, str]) -> Optional[Dict[str, Any]]:
    numero, linha = tarefa
    parsed = parsear_linha_gadget(linha)
    if parsed is None:
        return None
    endereco, assembly = parsed
    return analisar_gadget(endereco, assembly, numero)


def gerar_catalogo():
    if not ARQUIVO_GADGETS_BRUTO.exists():
        raise FileNotFoundError(ARQUIVO_GADGETS_BRUTO)
    with open(ARQUIVO_GADGETS_BRUTO, 'r', encoding='utf-8', errors='ignore') as f:
        linhas = f.readlines()
    processos = multiprocessing.cpu_count()
    print()
    print('========== GERAÇÃO DO CATÁLOGO ==========')
    print(f'[*] Linhas: {len(linhas)}')
    print(f'[*] Processos: {processos}')
    ARQUIVO_CATALOGO.parent.mkdir(parents=True, exist_ok=True)
    contadores = defaultdict(int)
    with open(ARQUIVO_CATALOGO, 'w', encoding='utf-8') as saida:
        tarefas = enumerate(linhas, start=1)
        with ProcessPoolExecutor(max_workers=processos) as executor:
            resultados = executor.map(processar_linha, tarefas, chunksize=100)
            for resultado in resultados:
                if resultado is None:
                    continue
                status = resultado['status']
                contadores[status] += 1
                saida.write(json.dumps(resultado, ensure_ascii=False, separators=(',', ':')) + '\n')
    print()
    print(f'[OK] Catálogo criado: {ARQUIVO_CATALOGO}')
    print()
    print('---------- STATUS ----------')
    for status, quantidade in sorted(contadores.items()):
        print(f'{status:30s}{quantidade}')


def carregar_jsonl(caminho: Path) -> List[Dict[str, Any]]:
    registros = []
    with open(caminho, 'r', encoding='utf-8', errors='ignore') as f:
        for numero, linha in enumerate(f, start=1):
            linha = linha.strip()
            if not linha:
                continue
            try:
                registros.append(json.loads(linha))
            except json.JSONDecodeError as exc:
                print(f'[!] JSON inválido em {caminho.name}, linha {numero}: {exc}')
    return registros

# -----------------------------------------------------------------------------
# Leitura da cadeia-alvo e requisitos
# -----------------------------------------------------------------------------
def parsear_cadeia(caminho: Path) -> List[Dict[str, Any]]:
    if not caminho.exists():
        raise FileNotFoundError(caminho)
    with open(caminho, 'r', encoding='utf-8', errors='ignore') as f:
        linhas = [linha.rstrip() for linha in f]
    etapas = []
    atual = None
    modo = None
    for linha in linhas:
        texto = linha.strip()
        if not texto:
            continue
        match = re.fullmatch('\\[(\\d+)\\]', texto)
        if match:
            if atual is not None:
                etapas.append(atual)
            atual = {'index': int(match.group(1)), 'gadget': None, 'stack_data': {}, 'postconditions': {}}
            modo = None
            continue
        if atual is None:
            continue
        if texto.upper() == 'GADGET:':
            modo = 'gadget'
            continue
        if texto.upper() == 'STACK DATA:':
            modo = 'stack'
            continue
        if texto.upper() == 'POSTCONDITION:':
            modo = 'post'
            continue
        if modo == 'gadget':
            texto_limpo = normalizar_assembly(texto)
            if texto_limpo.upper().startswith(('DIRECT:', 'API:', 'PTR:')):
                atual['is_direct_address'] = True
                atual['gadget'] = re.sub('^(DIRECT|API|PTR):\\s*', '', texto_limpo, flags=re.IGNORECASE)
            else:
                atual['is_direct_address'] = False
                atual['gadget'] = texto_limpo
            continue
        if modo == 'stack':
            match = re.fullmatch('([A-Za-z0-9]+)\\s*<-\\s*(0x[0-9A-Fa-f]+|\\d+)', texto)
            if match:
                reg = match.group(1).upper()
                valor = int(match.group(2), 0)
                atual['stack_data'][reg] = valor & 0xFFFFFFFF
            continue
        if modo == 'post':
            match = re.fullmatch('([A-Za-z0-9]+)\\s*==\\s*(0x[0-9A-Fa-f]+|\\d+)', texto)
            if match:
                reg = match.group(1).upper()
                valor = int(match.group(2), 0)
                atual['postconditions'][reg] = valor & 0xFFFFFFFF
    if atual is not None:
        etapas.append(atual)
    return [etapa for etapa in etapas if etapa.get('gadget')]


def criar_requisitos_alvo(etapa: Dict[str, Any]) -> Dict[str, Any]:
    if etapa.get('is_direct_address'):
        return {'is_direct_address': True, 'requirements': {}, 'semantic': {}, 'length': 0, 'body_length': 0, 'mnemonics': set(), 'transformations': set(), 'stack_data': etapa['stack_data'], 'postconditions': etapa['postconditions']}
    '\n    Obtém o fluxo simbólico do gadget-alvo.\n\n    A POSTCONDITION fornece o valor concreto esperado.\n    O gadget fornece a transformação estrutural.\n    '
    instrucoes = separar_instrucoes(etapa['gadget'])
    simbolico = executar_simbolicamente(instrucoes)
    requirements = {}
    for reg, valor in etapa['postconditions'].items():
        if reg == 'EIP':
            expr = simbolico['eip_expression']
        else:
            expr = simbolico['value_flow'].get(reg, expr_unknown('NO_VALUE_FLOW'))
        requirements[reg] = {'expression': list(canonicalizar_expr(expr)), 'expression_text': expr_to_string(expr), 'origin': classificar_origem(expr), 'concrete_value': valor}
    return {'requirements': requirements, 'semantic': simbolico, 'length': len(instrucoes), 'body_length': max(len(instrucoes) - 1, 0), 'mnemonics': set(descobrir_mnemonicos(instrucoes)), 'transformations': set(simbolico['transformations']), 'stack_data': etapa['stack_data'], 'postconditions': etapa['postconditions']}


def distancia_expressoes(candidato: Tuple, alvo: Tuple) -> Tuple[float, str]:
    """Compara duas expressões simbólicas usando os pesos configurados."""

    candidato = canonicalizar_expr(candidato)
    alvo = canonicalizar_expr(alvo)

    if candidato == alvo:
        return (0.0, "expressão exatamente igual")

    origem_c = classificar_origem(candidato)
    origem_a = classificar_origem(alvo)

    if origem_c == origem_a:
        if (
            candidato[0] == "UNARY"
            and alvo[0] == "UNARY"
            and candidato[1] == alvo[1]
        ):
            return (
                PESOS_DISTANCIA.expressao_mesma_transformacao_unaria,
                "mesma transformação unária",
            )

        if (
            candidato[0] == "BINARY"
            and alvo[0] == "BINARY"
            and candidato[1] == alvo[1]
        ):
            return (
                PESOS_DISTANCIA.expressao_mesma_operacao_binaria,
                "mesma operação binária",
            )

        return (
            PESOS_DISTANCIA.expressao_mesma_origem,
            "mesma origem do valor",
        )

    if {origem_c, origem_a} <= {"STACK", "CONSTANT"}:
        return (
            PESOS_DISTANCIA.expressao_origem_concreta_compativel,
            "origem concreta compatível",
        )

    return (
        PESOS_DISTANCIA.expressao_origem_incompativel,
        "origem incompatível",
    )


# -----------------------------------------------------------------------------
# Features, distância e seleção de candidatos
# -----------------------------------------------------------------------------
def extrair_features(gadget: Dict[str, Any]) -> Dict[str, Any]:
    semantic = gadget.get("semantic", {})
    control = gadget.get("control_flow", {})

    structured_flow = semantic.get("value_flow_structured", {})
    value_flow = {}

    for reg, expr in structured_flow.items():
        try:
            value_flow[reg] = tuple(expr)
        except Exception:
            value_flow[reg] = expr_unknown("INVALID_EXPRESSION")

    eip_structured = control.get("eip_expression_structured")

    if eip_structured is None:
        eip_expression = expr_unknown("NO_EIP_EXPRESSION")
    else:
        try:
            eip_expression = tuple(eip_structured)
        except Exception:
            eip_expression = expr_unknown("INVALID_EIP_EXPRESSION")

    return {
        "length": semantic.get(
            "length",
            gadget.get("instruction_count_total", 0),
        ),
        "body_length": semantic.get(
            "body_length",
            gadget.get("instruction_count_body", 0),
        ),
        "mnemonics": set(semantic.get("mnemonics", [])),
        "transformations": set(semantic.get("transformations", [])),
        "changed": set(semantic.get("registers_changed", [])),
        "referenced": set(semantic.get("registers_referenced", [])),
        "stack_read": bool(semantic.get("stack_read", False)),
        "stack_write": bool(semantic.get("stack_write", False)),
        "memory_read": bool(semantic.get("memory_read", False)),
        "memory_write": bool(semantic.get("memory_write", False)),
        "stack_delta": semantic.get("stack_delta"),
        "pushad": semantic.get("pushad_count", 0) > 0,
        "ret_immediate": semantic.get("ret_immediate", 0),
        "value_flow": value_flow,
        "eip_expression": eip_expression,
        "unknown_instructions": set(
            semantic.get("unknown_instructions", [])
        ),
    }


def calcular_distancia(
    candidato: Dict[str, Any],
    alvo: Dict[str, Any],
) -> Tuple[float, Dict[str, Any]]:
    """Calcula a distância e registra a contribuição de cada característica.

    A soma de ``score_breakdown.values()`` é igual ao ``score`` retornado.
    Penalidades aparecem como valores positivos e bônus como valores negativos.
    """

    c = extrair_features(candidato)

    target_requirements = alvo.get("requirements", {})
    target_semantic = alvo.get("semantic", {})
    
    # Se o alvo não exige fluxo de dados e altera massivamente os registradores (bloco atômico)
    if not target_requirements and len(target_semantic.get("transformations", set())) > 0:
        # Verifica se o candidato também possui o comportamento de bloco atômico correspondente
        if target_semantic.get("stack_write", False) and not c.get("stack_write", False):
            return (
                float("inf"),
                {
                    "requirements": {},
                    "candidate_value_flow": {},
                    "candidate_eip": "",
                    "reasons": [],
                    "warnings": ["alvo estrutural de bloco exige comportamento de pilha compatível"],
                    "score_breakdown": {}
                }
            )
        
    score = 0.0
    reasons = []
    warnings = []

    score_breakdown = {
        "fluxo_valor": 0.0,
        "fontes_concretas": 0.0,
        "registradores_extras": 0.0,
        "transformacoes": 0.0,
        "stack": 0.0,
        "pushad": 0.0,
        "memoria": 0.0,
        "eip": 0.0,
        "comprimento": 0.0,
        "ret_immediate": 0.0,
        "instrucoes_desconhecidas": 0.0,
    }

    def aplicar(criterio: str, valor: float) -> None:
        nonlocal score
        score += valor
        score_breakdown[criterio] += valor

    requirements = alvo.get("requirements", {})

    for reg, requirement in requirements.items():
        target_expr = tuple(requirement["expression"])

        if reg == "EIP":
            candidate_expr = c["eip_expression"]
        else:
            candidate_expr = c["value_flow"].get(reg)

        if candidate_expr is None:
            aplicar(
                "fluxo_valor",
                PESOS_DISTANCIA.fluxo_valor_ausente,
            )
            warnings.append(
                f"{reg}: candidato não apresenta fluxo de valor identificável"
            )
            continue

        expr_score, expr_reason = distancia_expressoes(
            candidate_expr,
            target_expr,
        )
        aplicar("fluxo_valor", expr_score)

        if expr_score <= PESOS_DISTANCIA.expressao_mesma_origem:
            reasons.append(f"{reg}: {expr_reason}")
        else:
            warnings.append(f"{reg}: {expr_reason}")

        target_value = requirement.get("concrete_value")

        if (
            target_value is not None
            and candidate_expr[0] == "CONST"
            and candidate_expr[1] == target_value
        ):
            aplicar(
                "fontes_concretas",
                -PESOS_DISTANCIA.bonus_constante_direta,
            )
            reasons.append(
                f"{reg}: produz diretamente a constante esperada"
            )

        elif candidate_expr[0] == "STACK":
            aplicar(
                "fontes_concretas",
                -PESOS_DISTANCIA.bonus_valor_via_stack,
            )
            reasons.append(
                f"{reg}: valor pode ser fornecido pela STACK"
            )

    outputs = set(requirements.keys())
    outputs_gpr = outputs & REGISTRADORES_GERAIS
    changed_gpr = c["changed"] & REGISTRADORES_GERAIS
    extras = changed_gpr - outputs_gpr

    # SOLUÇÃO GENÉRICA (Corrigida): Se o alvo não exige saídas em registradores GPR específicos 
    # (ex: STEP 6 focado em PUSHAD) e o candidato altera em massa (>= 6 GPRs), limpamos os extras.
    if not outputs_gpr and len(c.get("changed", [])) >= 6:
        extras.clear()

    if extras:
        penalidade_extras = min(
            PESOS_DISTANCIA.registradores_extras_base
            + len(extras) * PESOS_DISTANCIA.registradores_extras_por_reg,
            PESOS_DISTANCIA.registradores_extras_max,
        )
        aplicar("registradores_extras", penalidade_extras)
        warnings.append(
            "registradores adicionais alterados: "
            + ", ".join(sorted(extras))
        )

    target_transforms = alvo.get("transformations", set())
    common = c["transformations"] & target_transforms

    if common:
        bonus_transformacoes = min(
            len(common)
            * PESOS_DISTANCIA.bonus_transformacao_comum_por_item,
            PESOS_DISTANCIA.bonus_transformacao_comum_max,
        )
        aplicar("transformacoes", -bonus_transformacoes)
        reasons.append(
            "transformações em comum: "
            + ", ".join(sorted(common))
        )

    target_stack_read = "STACK_TO_REGISTER" in target_transforms
    target_stack_write = (
        "REGISTER_TO_STACK" in target_transforms
        or "PUSHAD" in target_transforms
    )

    if target_stack_read:
        if c["stack_read"]:
            aplicar(
                "stack",
                -PESOS_DISTANCIA.bonus_leitura_stack,
            )
            reasons.append("candidato lê a STACK")
        else:
            aplicar(
                "stack",
                PESOS_DISTANCIA.penalidade_leitura_stack_ausente,
            )
            warnings.append("alvo depende de leitura da STACK")

    if target_stack_write:
        if c["stack_write"]:
            aplicar(
                "stack",
                -PESOS_DISTANCIA.bonus_escrita_stack,
            )
            reasons.append("candidato escreve na STACK")
        else:
            aplicar(
                "stack",
                PESOS_DISTANCIA.penalidade_escrita_stack_ausente,
            )
            warnings.append("alvo depende de escrita na STACK")

    target_pushad = "PUSHAD" in target_transforms

    if target_pushad:
        if c["pushad"]:
            aplicar(
                "pushad",
                -PESOS_DISTANCIA.bonus_pushad,
            )
            reasons.append("candidato também possui PUSHAD")
        else:
            aplicar(
                "pushad",
                PESOS_DISTANCIA.penalidade_pushad_ausente,
            )
            warnings.append("alvo possui PUSHAD")

    target_memory_read = bool(
        alvo.get("semantic", {}).get("memory_read", False)
    )

    if target_memory_read != c["memory_read"]:
        aplicar(
            "memoria",
            PESOS_DISTANCIA.penalidade_memory_read_incompativel,
        )

    if "EIP" in outputs:
        if c["eip_expression"][0] != "UNKNOWN":
            reasons.append("candidato possui expressão de EIP")
        else:
            aplicar(
                "eip",
                PESOS_DISTANCIA.penalidade_eip_ausente,
            )
            warnings.append(
                "não foi identificado fluxo de valor para EIP"
            )

    target_length = alvo.get("length", 0)
    candidate_length = c["length"]
    length_difference = abs(candidate_length - target_length)

    penalidade_comprimento = min(
        length_difference * PESOS_DISTANCIA.comprimento_por_instrucao,
        PESOS_DISTANCIA.comprimento_max,
    )
    aplicar("comprimento", penalidade_comprimento)

    target_instrucoes = separar_instrucoes(alvo.get("gadget", ""))
    target_ret_imm = 0

    if target_instrucoes:
        _, target_ret_imm = classificar_terminador(
            target_instrucoes[-1]
        )

    candidate_ret_imm = c["ret_immediate"]

    if target_ret_imm != candidate_ret_imm:
        penalidade_ret = min(
            abs(target_ret_imm - candidate_ret_imm)
            * PESOS_DISTANCIA.ret_immediate_por_unidade,
            PESOS_DISTANCIA.ret_immediate_max,
        )
        aplicar("ret_immediate", penalidade_ret)

    if c["unknown_instructions"]:
        penalidade_unknown = min(
            len(c["unknown_instructions"])
            * PESOS_DISTANCIA.instrucao_desconhecida_por_item,
            PESOS_DISTANCIA.instrucao_desconhecida_max,
        )
        aplicar("instrucoes_desconhecidas", penalidade_unknown)
        warnings.append(
            "há instruções cuja semântica simbólica não foi identificada"
        )

    detalhes = {
        "requirements": {
            reg: {
                "expression": requirement["expression_text"],
                "origin": requirement["origin"],
                "concrete_value": (
                    hex(requirement["concrete_value"])
                    if requirement.get("concrete_value") is not None
                    else None
                ),
            }
            for reg, requirement in requirements.items()
        },
        "candidate_value_flow": {
            reg: expr_to_string(expr)
            for reg, expr in c["value_flow"].items()
        },
        "candidate_eip": expr_to_string(c["eip_expression"]),
        "reasons": reasons,
        "warnings": warnings,
        "target_length": target_length,
        "candidate_length": candidate_length,
        "length_difference": length_difference,
        "target_ret_immediate": target_ret_imm,
        "candidate_ret_immediate": candidate_ret_imm,
        "score_breakdown": score_breakdown,
    }

    return (score, detalhes)


def chave_diversidade(gadget: Dict[str, Any]) -> Tuple:
    semantic = gadget.get('semantic', {})
    return (
        semantic.get('length'),
        tuple(sorted(semantic.get('transformations', []))),
        tuple(sorted(semantic.get('registers_changed', []))),
        semantic.get('stack_read', False),
        semantic.get('stack_write', False),
        semantic.get('memory_read', False),
        semantic.get('memory_write', False),
    )


def gadget_utilizavel(gadget: Dict[str, Any]) -> bool:
    status = gadget.get('status')
    if status == 'success':
        return True
    if status == 'partial_execution_error':
        return gadget.get('validation', {}).get('tests_successful', 0) > 0
    return False


def obter_mnemonicos_gadget(gadget: Dict[str, Any]) -> List[str]:
    semantic = gadget.get('semantic', {})
    mnemonicos = semantic.get('mnemonics')

    if mnemonicos:
        return [str(mnemonico).upper() for mnemonico in mnemonicos]

    instrucoes = gadget.get('instructions') or []
    textos = []
    for instrucao in instrucoes:
        if isinstance(instrucao, dict):
            texto = instrucao.get('asm', '')
        else:
            texto = str(instrucao)
        if texto:
            textos.append(texto)

    if not textos and gadget.get('asm'):
        textos = separar_instrucoes(gadget['asm'])

    return descobrir_mnemonicos(textos)


def gadget_contem_nop(gadget: Dict[str, Any]) -> bool:
    return 'NOP' in obter_mnemonicos_gadget(gadget)


def obter_comprimento_gadget(gadget: Dict[str, Any]) -> int:
    semantic = gadget.get('semantic', {})
    comprimento = semantic.get('length')

    if comprimento is None:
        comprimento = gadget.get('instruction_count_total', 0)

    try:
        return int(comprimento)
    except (TypeError, ValueError):
        return 0


def gadget_longo(gadget: Dict[str, Any]) -> bool:
    return obter_comprimento_gadget(gadget) >= MIN_INSTRUCOES_GADGET_LONGO


def selecionar_candidatos(
    catalogo: List[Dict[str, Any]],
    alvos: List[Dict[str, Any]],
    etapas_com_restricao_longos: Optional[Set[int]] = None,
) -> List[Dict[str, Any]]:
    etapas_com_restricao_longos = etapas_com_restricao_longos or set()
    utilizaveis = [gadget for gadget in catalogo if gadget_utilizavel(gadget)]
    base = [gadget for gadget in utilizaveis if not gadget_contem_nop(gadget)]
    base_longa = [gadget for gadget in base if gadget_longo(gadget)]
    print()
    print('========== FILTRO ==========')
    print(f'[*] Gadgets utilizáveis: {len(utilizaveis)}')
    print(f'[*] Gadgets removidos por conter NOP: {len(utilizaveis) - len(base)}')
    print(f'[*] Gadgets utilizáveis sem NOP: {len(base)}')
    print(f'[*] Gadgets longos utilizáveis: {len(base_longa)}')
    if etapas_com_restricao_longos:
        etapas = ', '.join(f'{indice:02d}' for indice in sorted(etapas_com_restricao_longos))
        print(f'[*] Etapas com restrição de gadgets longos: {etapas}')
    else:
        print('[*] Etapas com restrição de gadgets longos: nenhuma')
    resultado = []
    for alvo in alvos:
        if alvo.get('is_direct_address'):
            print(f"\nAlvo [{alvo['index']:02d}] (Endereço Direto/API): {alvo['gadget']}")
            eip_post = alvo.get('postconditions', {}).get('EIP')
            if eip_post is not None:
                addr_hex = hex32(eip_post)
            else:
                addr_hex = alvo['gadget'] if alvo['gadget'].lower().startswith('0x') else '0x00000000'
            candidato_direto = {'id': f"DIRECT_{alvo['index']:02d}", 'address': addr_hex, 'asm': alvo['gadget'], 'instruction_count_total': 0, 'instruction_count_body': 0, 'instructions': [], 'semantic': {}, 'control_flow': {}, '_filter': {'target_index': alvo['index'], 'distance': 0.0, 'details': {'reasons': ['Endereço de API / Ponteiro direto estático'], 'warnings': [], 'requirements': {}}}}
            resultado.append(candidato_direto)
            print(f"      {candidato_direto['id']} score=0.0 address={addr_hex} {candidato_direto['asm']}")
            continue
        restringir_longos = alvo['index'] in etapas_com_restricao_longos
        base_alvo = base_longa if restringir_longos else base
        avaliados = []
        for candidato in base_alvo:
            score, detalhes = calcular_distancia(candidato, alvo)
            if score > DISTANCIA_MAXIMA:
                continue
            copia = dict(candidato)
            copia['_filter'] = {
                'target_index': alvo['index'],
                'distance': round(score, 4),
                'details': detalhes,
            }
            avaliados.append(copia)
        avaliados.sort(key=lambda x: x['_filter']['distance'])
        grupos = defaultdict(int)
        selecionados = []
        for candidato in avaliados:
            grupo = chave_diversidade(candidato)
            if grupos[grupo] >= MAX_POR_GRUPO:
                continue
            grupos[grupo] += 1
            selecionados.append(candidato)
            if len(selecionados) >= MAX_CANDIDATOS_POR_ALVO:
                break
        resultado.extend(selecionados)
        print()
        print(f"Alvo [{alvo['index']:02d}] {alvo['gadget']}")
        if restringir_longos:
            print(f'    Restrição: somente gadgets com >= {MIN_INSTRUCOES_GADGET_LONGO} instruções')
        print(f'    Candidatos selecionados: {len(selecionados)}')
        for candidato in selecionados:
            print(f"      {candidato['id']} score={candidato['_filter']['distance']} {candidato['asm']}")
    return resultado


def consolidar(candidatos: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    por_endereco = {}
    for candidato in candidatos:
        endereco = candidato['address']
        if endereco not in por_endereco:
            copia = dict(candidato)
            copia['_filter'] = {'targets': []}
            por_endereco[endereco] = copia
        filtro = candidato['_filter']
        por_endereco[endereco]['_filter']['targets'].append(
            {
                'target_index': filtro['target_index'],
                'distance': filtro['distance'],
                'details': filtro['details'],
            }
        )
    resultado = list(por_endereco.values())
    for candidato in resultado:
        targets = candidato['_filter']['targets']
        targets.sort(key=lambda x: x['distance'])
        candidato['_filter']['best_distance'] = targets[0]['distance'] if targets else None
    resultado.sort(key=lambda x: x['_filter']['best_distance'])
    return resultado

# -----------------------------------------------------------------------------
# Serialização das saídas para a etapa LLM
# -----------------------------------------------------------------------------
# A estrutura dos JSONs é mantida exatamente para preservar compatibilidade com
# os consumidores existentes do catálogo/candidatos.
def criar_item_llm(
    candidato: Optional[Dict[str, Any]],
    alvo: Dict[str, Any],
) -> Dict[str, Any]:
    if alvo.get('is_direct_address'):
        eip_post = alvo.get('postconditions', {}).get('EIP')
        if eip_post is not None:
            addr_hex = hex32(eip_post)
        else:
            addr_hex = alvo['gadget'] if alvo['gadget'].lower().startswith('0x') else '0x00000000'
        return {'target': {'index': alvo['index'], 'gadget': alvo['gadget'], 'stack_data': {k: hex(v) for k, v in alvo.get('stack_data', {}).items()}, 'postconditions': {k: hex(v) for k, v in alvo.get('postconditions', {}).items()}, 'requirements': {}}, 'candidate': {'id': f"DIRECT_{alvo['index']:02d}", 'address': addr_hex, 'asm': alvo['gadget'], 'instruction_count_total': 0, 'instruction_count_body': 0, 'instructions': [], 'semantic': {}, 'control_flow': {}}, 'ranking': {'distance': 0.0, 'reasons': ['Endereço estático / Ponteiro direto genérico'], 'warnings': []}}
    filtro = candidato.get('_filter', {})
    details = filtro.get('details', {})
    return {'target': {'index': alvo['index'], 'gadget': alvo['gadget'], 'stack_data': {reg: hex(valor) for reg, valor in alvo.get('stack_data', {}).items()}, 'postconditions': {reg: hex(valor) for reg, valor in alvo.get('postconditions', {}).items()}, 'requirements': details.get('requirements', {})}, 'candidate': {'id': candidato['id'], 'address': candidato['address'], 'asm': candidato['asm'], 'instruction_count_total': candidato['instruction_count_total'], 'instruction_count_body': candidato['instruction_count_body'], 'instructions': candidato['instructions'], 'semantic': candidato['semantic'], 'control_flow': candidato['control_flow']}, 'ranking': {'distance': filtro.get('distance'), 'reasons': details.get('reasons', []), 'warnings': details.get('warnings', []), 'details': details}}


def salvar_candidatos_por_etapa(
    candidatos: List[Dict[str, Any]],
    alvos: List[Dict[str, Any]],
) -> None:
    DIRETORIO_CANDIDATOS_POR_ETAPA.mkdir(parents=True, exist_ok=True)
    alvos_por_indice = {alvo['index']: alvo for alvo in alvos}
    candidatos_por_etapa = defaultdict(list)
    for candidato in candidatos:
        filtro = candidato.get('_filter', {})
        indice = filtro.get('target_index')
        if indice is None:
            continue
        candidatos_por_etapa[indice].append(candidato)
    for indice, alvo in sorted(alvos_por_indice.items()):
        etapa_candidatos = candidatos_por_etapa.get(indice, [])
        etapa_candidatos.sort(key=lambda x: x['_filter']['distance'])
        caminho = DIRETORIO_CANDIDATOS_POR_ETAPA / f'etapa_{indice:02d}.jsonl'
        with open(caminho, 'w', encoding='utf-8') as f:
            for candidato in etapa_candidatos:
                item = criar_item_llm(candidato, alvo)
                f.write(json.dumps(item, ensure_ascii=False, separators=(',', ':')) + '\n')
        print(f'[OK] Etapa [{indice:02d}] -> {len(etapa_candidatos)} candidatos -> {caminho.name}')


def salvar_arquivo_global(
    candidatos: List[Dict[str, Any]],
    alvos: List[Dict[str, Any]],
) -> None:
    alvos_por_indice = {alvo['index']: alvo for alvo in alvos}
    with open(ARQUIVO_CANDIDATOS_GLOBAL, 'w', encoding='utf-8') as f:
        for candidato in candidatos:
            targets = candidato.get('_filter', {}).get('targets', [])
            for target_info in targets:
                indice = target_info['target_index']
                alvo = alvos_por_indice.get(indice)
                if alvo is None:
                    continue
                copia = dict(candidato)
                copia['_filter'] = {
                    'target_index': indice,
                    'distance': target_info['distance'],
                    'details': target_info['details'],
                }
                item = criar_item_llm(copia, alvo)
                f.write(json.dumps(item, ensure_ascii=False, separators=(',', ':')) + '\n')
    print()
    print('[OK] Arquivo global:')
    print(ARQUIVO_CANDIDATOS_GLOBAL)

def montar_alvos(etapas: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    alvos = []
    for etapa in etapas:
        perfil = criar_requisitos_alvo(etapa)
        alvo = {
            'index': etapa['index'],
            'gadget': etapa['gadget'],
            'is_direct_address': etapa.get('is_direct_address', False),
            'stack_data': etapa['stack_data'],
            'postconditions': etapa['postconditions'],
            'requirements': perfil['requirements'],
            'semantic': perfil['semantic'],
            'length': perfil['length'],
            'body_length': perfil['body_length'],
            'mnemonics': perfil['mnemonics'],
            'transformations': perfil['transformations'],
        }
        alvos.append(alvo)
    return alvos


def ler_inteiro(
    mensagem: str,
    valor_minimo: int,
    valor_maximo: int,
    padrao: Optional[int] = None,
) -> int:
    while True:
        sufixo_padrao = f' [{padrao}]' if padrao is not None else ''
        texto = input(f'{mensagem}{sufixo_padrao}: ').strip()

        if not texto and padrao is not None:
            return padrao

        try:
            valor = int(texto)
        except ValueError:
            print('[!] Informe um número inteiro.')
            continue

        if valor_minimo <= valor <= valor_maximo:
            return valor

        print(f'[!] Informe um valor entre {valor_minimo} e {valor_maximo}.')


def escolher_etapa_com_restricao(alvos: List[Dict[str, Any]]) -> Set[int]:
    print()
    print('========== ETAPAS DISPONÍVEIS ==========')
    for alvo in alvos:
        marcador = ' (endereço direto)' if alvo.get('is_direct_address') else ''
        print(f"{alvo['index']:2d} - {alvo['gadget']}{marcador}")

    indices = {alvo['index'] for alvo in alvos}
    while True:
        indice = ler_inteiro(
            'Escolha a etapa que deve aceitar somente gadgets longos',
            min(indices),
            max(indices),
        )
        if indice in indices:
            return {indice}
        print('[!] Etapa inexistente na cadeia-alvo.')


def calcular_quantidade_por_percentual(total: int, percentual: int) -> int:
    if percentual <= 0:
        return 0
    if percentual >= 100:
        return total

    quantidade = (total * percentual + 50) // 100
    return max(1, min(total, quantidade))


def ler_percentual_teste_k() -> int:
    opcoes = ', '.join(f'{percentual}%' for percentual in PERCENTUAIS_TESTE_K)

    while True:
        texto = input(f'Informe K ({opcoes}): ').strip().replace('%', '')

        try:
            percentual = int(texto)
        except ValueError:
            print('[!] Informe um percentual inteiro válido.')
            continue

        if percentual in PERCENTUAIS_TESTE_K:
            return percentual

        print(f'[!] K deve ser um destes valores: {opcoes}.')


def sortear_etapas_por_percentual(alvos: List[Dict[str, Any]]) -> Set[int]:
    etapas_sorteaveis = [
        alvo['index']
        for alvo in alvos
        if not alvo.get('is_direct_address')
    ]

    if not etapas_sorteaveis:
        print('[!] Não há etapas substituíveis para sortear.')
        return set()

    print()
    print('========== TESTE COM K ==========')
    print('K representa a proporção de etapas sorteadas que aceitarão somente gadgets longos.')
    print('As demais etapas continuarão sem essa restrição.')
    percentual = ler_percentual_teste_k()
    quantidade = calcular_quantidade_por_percentual(
        len(etapas_sorteaveis),
        percentual,
    )

    if quantidade == 0:
        print('[*] K = 0%: nenhuma etapa terá restrição de gadgets longos.')
        return set()

    rng = random.Random(SEMENTE_TESTE_K)
    sorteadas = set(rng.sample(etapas_sorteaveis, quantidade))
    print(
        f'[*] K = {percentual}% de {len(etapas_sorteaveis)} etapas '
        f'=> {quantidade} etapa(s) com restrição longa.'
    )
    print(
        '[*] Etapas sorteadas para restrição longa: '
        + ', '.join(f'{indice:02d}' for indice in sorted(sorteadas))
    )
    print(f'[*] Semente usada no sorteio: {SEMENTE_TESTE_K}')
    return sorteadas


def escolher_experimento(alvos: List[Dict[str, Any]]) -> Set[int]:
    while True:
        print()
        print('======================================================')
        print('EXPERIMENTOS DO FILTRO')
        print('======================================================')
        print('1 - Uma etapa escolhida com somente gadgets longos')
        print('2 - Teste com proporção K de etapas com somente gadgets longos')
        print('0 - Execução original, sem restrição de gadgets longos')
        opcao = input('Escolha uma opção: ').strip()

        if opcao == '1':
            return escolher_etapa_com_restricao(alvos)
        if opcao == '2':
            return sortear_etapas_por_percentual(alvos)
        if opcao == '0':
            return set()

        print('[!] Opção inválida.')


def executar_pipeline(etapas_com_restricao_longos: Set[int]) -> None:
    catalogo = carregar_jsonl(ARQUIVO_CATALOGO)
    print()
    print(f'[*] Registros carregados: {len(catalogo)}')

    etapas = parsear_cadeia(ARQUIVO_CADEIA_ALVO)
    print()
    print(f'[*] Etapas da cadeia: {len(etapas)}')
    if not etapas:
        raise RuntimeError('Nenhuma etapa encontrada na cadeia-alvo.')

    alvos = montar_alvos(etapas)
    candidatos = selecionar_candidatos(
        catalogo,
        alvos,
        etapas_com_restricao_longos=etapas_com_restricao_longos,
    )
    print()
    print(f'[*] Candidatos antes da consolidação: {len(candidatos)}')
    candidatos = consolidar(candidatos)
    print(f'[*] Candidatos únicos globais: {len(candidatos)}')
    salvar_candidatos_por_etapa(candidatos, alvos)
    salvar_arquivo_global(candidatos, alvos)
    print()
    print('========== ESTATÍSTICAS ==========')
    distribuicao = defaultdict(int)
    for candidato in candidatos:
        tamanho = candidato['instruction_count_total']
        distribuicao[tamanho] += 1
    for tamanho, quantidade in sorted(distribuicao.items()):
        print(f'{tamanho:2d} instruções: {quantidade}')


# -----------------------------------------------------------------------------
# Orquestração do pipeline
# -----------------------------------------------------------------------------
def main():
    print('======================================================')
    print('CATÁLOGO + FLUXO DE VALOR + FILTRO POR ETAPA')
    print('======================================================')
    etapas = parsear_cadeia(ARQUIVO_CADEIA_ALVO)
    print()
    print(f'[*] Etapas da cadeia: {len(etapas)}')
    if not etapas:
        raise RuntimeError('Nenhuma etapa encontrada na cadeia-alvo.')
    alvos = montar_alvos(etapas)
    etapas_com_restricao_longos = escolher_experimento(alvos)
    gerar_catalogo()
    executar_pipeline(etapas_com_restricao_longos)
    print()
    print('======================================================')
    print('CONCLUÍDO')
    print('======================================================')
if __name__ == '__main__':
    multiprocessing.freeze_support()
    main()
