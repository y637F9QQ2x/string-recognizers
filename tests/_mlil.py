"""Builders for fake MLIL instructions (shapes follow binaryninja.mediumlevelil)."""

import binaryninja as bn

OP = bn.MediumLevelILOperation


def stack_var(offset):
    return bn.Variable(None, bn.VariableSourceType.StackVariableSourceType, 0, offset)


def reg_var(number):
    return bn.Variable(None, bn.VariableSourceType.RegisterVariableSourceType, 0, number)


def const(value, size=4):
    return bn.MediumLevelILInstruction(OP.MLIL_CONST, size=size, constant=value)


def const_ptr(value, size=8):
    return bn.MediumLevelILInstruction(OP.MLIL_CONST_PTR, size=size, constant=value)


def const_data(data):
    return bn.MediumLevelILInstruction(OP.MLIL_CONST_DATA, size=len(data), constant_data=bn.ConstantData(data))


def var(variable, size=8, value=None):
    return bn.MediumLevelILInstruction(OP.MLIL_VAR, size=size, src=variable, value=value)


def load(src, size):
    return bn.MediumLevelILInstruction(OP.MLIL_LOAD, size=size, src=src)


def address_of(variable):
    return bn.MediumLevelILInstruction(OP.MLIL_ADDRESS_OF, size=8, src=variable)


def address_of_field(variable, offset):
    return bn.MediumLevelILInstruction(OP.MLIL_ADDRESS_OF_FIELD, size=8, src=variable, offset=offset)


def add(left, right):
    return bn.MediumLevelILInstruction(OP.MLIL_ADD, size=8, left=left, right=right)


def set_var(dest, src, size, address):
    return bn.MediumLevelILInstruction(OP.MLIL_SET_VAR, address, size, dest=dest, src=src)


def set_var_field(dest, offset, src, size, address):
    return bn.MediumLevelILInstruction(OP.MLIL_SET_VAR_FIELD, address, size, dest=dest, offset=offset, src=src)


def store(dest, src, size, address):
    return bn.MediumLevelILInstruction(OP.MLIL_STORE, address, size, dest=dest, src=src)


def call(address):
    return bn.MediumLevelILInstruction(OP.MLIL_CALL, address, 0)


def function(view, start, instructions, end=None, name=None):
    return view.add_fake_function(start, end if end is not None else start + 0x100, name=name,
                                  mlil=bn.MediumLevelILFunction(instructions))


def store_struct(dest, offset, src, size, address):
    return bn.MediumLevelILInstruction(OP.MLIL_STORE_STRUCT, address, size, dest=dest, offset=offset, src=src)


def frame_pointer(variable, offset, possible=False):
    """A register variable whose value MLIL data flow knows to be the stack frame offset ``offset``."""
    known = bn.RegisterValue(bn.RegisterValueType.StackFrameOffset, offset)
    if possible:
        expr = bn.MediumLevelILInstruction(OP.MLIL_VAR, size=8, src=variable)
        expr.possible_values = known
        return expr
    return bn.MediumLevelILInstruction(OP.MLIL_VAR, size=8, src=variable, value=known)
