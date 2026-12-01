"""Conservative editor-only literal inference; never affects consensus compilation.

Only whole literals and parenthesized whole literals are inferred. Expressions,
function calls, and identifiers deliberately remain unknown.
"""
import re
import ast

_INTEGER = re.compile(r'(?:0|[1-9][0-9]*)\Z')
_STRING = re.compile(r'"(?:[^"\\]|\\["\\nrt])*"\Z', re.S)


def infer_literal(expression):
    if not isinstance(expression, str) or len(expression) > 4096:
        return None
    value = expression.strip()
    for _ in range(8):
        if value.startswith('(') and value.endswith(')'):
            value = value[1:-1].strip()
        else:
            break
    if value in ('true', 'false'):
        return 'Bool'
    if _STRING.fullmatch(value):
        return 'String'
    if _INTEGER.fullmatch(value):
        return 'U64' if int(value) <= 2**64 - 1 else None
    return None



def infer_expression(expression):
    """Infer a small, side-effect-free expression subset for editor hints.

    Never evaluates user expressions or resolves variables/functions. This is
    deliberately not the compiler type checker.
    """
    literal = infer_literal(expression)
    if literal is not None:
        return literal
    if not isinstance(expression, str) or len(expression) > 4096:
        return None
    try:
        tree = ast.parse(expression.strip(), mode='eval')
    except (SyntaxError, ValueError, RecursionError):
        return None
    if sum(1 for _ in ast.walk(tree)) > 128:
        return None

    # Compute bounded constants rather than inferring solely from operand types:
    # U64 arithmetic can underflow/overflow, and modulo by zero is invalid.
    LIMIT = 2**64 - 1
    def checked(node, depth=0):
        if depth > 24:
            return None
        if isinstance(node, ast.Name) and node.id in ("true", "false"):
            return ("Bool", node.id == "true")
        if isinstance(node, ast.Constant):
            value = node.value
            if type(value) is bool:
                return ('Bool', value)
            if type(value) is str and len(value) <= 4096:
                return ('String', value)
            if type(value) is int and 0 <= value <= LIMIT:
                return ('U64', value)
            return None
        if isinstance(node, ast.UnaryOp) and isinstance(node.op, ast.Not):
            operand = checked(node.operand, depth + 1)
            return ('Bool', None) if operand is not None and operand[0] == 'Bool' else None
        if isinstance(node, ast.BoolOp) and type(node.op) in (ast.And, ast.Or):
            if len(node.values) > 16:
                return None
            operands = [checked(item, depth + 1) for item in node.values]
            return ('Bool', None) if all(item is not None and item[0] == 'Bool' for item in operands) else None
        if isinstance(node, ast.IfExp):
            condition = checked(node.test, depth + 1)
            yes = checked(node.body, depth + 1)
            no = checked(node.orelse, depth + 1)
            if condition is not None and condition[0] == 'Bool' and yes is not None and no is not None and yes[0] == no[0]:
                return (yes[0], None)
            return None
        if isinstance(node, ast.BinOp) and type(node.op) in (ast.Add, ast.Sub, ast.Mult, ast.Mod):
            left, right = checked(node.left, depth + 1), checked(node.right, depth + 1)
            if left is None or right is None:
                return None
            if isinstance(node.op, ast.Add) and left[0] == right[0] == 'String':
                result = left[1] + right[1]
                return ('String', result) if len(result) <= 4096 else None
            if left[0] != 'U64' or right[0] != 'U64':
                return None
            x, y = left[1], right[1]
            if isinstance(node.op, ast.Add):
                value = x + y
            elif isinstance(node.op, ast.Sub):
                value = x - y
            elif isinstance(node.op, ast.Mult):
                value = x * y
            else:
                if y == 0:
                    return None
                value = x % y
            return ('U64', value) if 0 <= value <= LIMIT else None
        if isinstance(node, ast.Compare) and len(node.ops) == 1 and type(node.ops[0]) in (
                ast.Eq, ast.NotEq, ast.Lt, ast.LtE, ast.Gt, ast.GtE):
            left = checked(node.left, depth + 1)
            right = checked(node.comparators[0], depth + 1)
            if left is not None and right is not None and left[0] == right[0]:
                if type(node.ops[0]) in (ast.Lt, ast.LtE, ast.Gt, ast.GtE) and left[0] != 'U64':
                    return None
                return ('Bool', None)  # only type matters; no expression evaluation
        return None

    result = checked(tree.body)
    return result[0] if result else None

def declaration_type(source, name, position, masked_source=None):
    """Inspect a single let binding at its exact declaration offset."""
    if not isinstance(source, str) or not isinstance(name, str):
        return None
    code = masked_source if masked_source is not None else source
    if position < 0 or position >= len(code) or code[position:position+len(name)] != name:
        return None
    tail = source[position + len(name):]
    annotated = re.match(r'\s*:\s*([A-Za-z_][A-Za-z_0-9]*)', tail)
    if annotated:
        return annotated.group(1)
    # Only infer simple initializers on the declaration's own line.
    initializer = re.match(r'[ \t]*=[ \t]*([^;\r\n]*)(?:;|$)', tail)
    return infer_expression(initializer.group(1)) if initializer else None
