# SPDX-License-Identifier: LGPL-2.1-or-later
#
# This file is part of libcxlmi.
#
# The macros of the C headers that clang2py cannot translate: the
# function-like ones, and the object-like ones that give a new object at
# each use, an array initializer (a UUID) or a compound literal (a tunnel
# path). gen-bindings.py appends it to the generated module, whose names it
# uses, after the constants of the other object-like macros and
# _CXLMI_ARRAY_MACROS, the bytes of each array initializer.


def cxlmi_for_each_endpoint(ctx):
    """Iterate the endpoints of @ctx: cxlmi_for_each_endpoint(m, e)"""
    ep = cxlmi_first_endpoint(ctx)
    while ep:
        yield ep
        ep = cxlmi_next_endpoint(ctx, ep)


def cxlmi_for_each_endpoint_safe(ctx):
    """Iterate the endpoints of @ctx, any of which the loop may close:
    cxlmi_for_each_endpoint_safe(m, e, _e)"""
    ep = cxlmi_first_endpoint(ctx)
    while ep:
        nxt = cxlmi_next_endpoint(ctx, ep)
        yield ep
        ep = nxt


def CXLMI_TUNNEL_INITIALIZER(*hops):
    """A struct cxlmi_tunnel_info of @hops, each a (type, id) pair, the
    rest CXLMI_TUNNEL_HOP_NONE: CXLMI_TUNNEL_INITIALIZER(...). Pass it
    where a function takes a struct cxlmi_tunnel_info *, and None for
    CXLMI_NO_TUNNEL. As in C, type and id are kept to 8 and 16 bits."""
    if len(hops) > CXLMI_TUNNEL_MAX_HOPS:
        raise ValueError(f'{len(hops)} hops, more than '
                         f'CXLMI_TUNNEL_MAX_HOPS ({CXLMI_TUNNEL_MAX_HOPS})')
    ti = struct_cxlmi_tunnel_info()
    for i, (hop_type, hop_id) in enumerate(hops):
        ti.hops[i].type = hop_type
        ti.hops[i].id = hop_id
    return ti


# DEFINE_CXLMI_TUNNEL*(name, ...) declare a variable: in Python, assign
# what they return to it, as in ti = DEFINE_CXLMI_TUNNEL((type, id), ...).
def DEFINE_CXLMI_TUNNEL(*hops):
    """A tunnel path of @hops, (type, id) pairs: DEFINE_CXLMI_TUNNEL()"""
    return CXLMI_TUNNEL_INITIALIZER(*hops)


def DEFINE_CXLMI_TUNNEL_MLD(ld):
    """To LD @ld of an MLD: DEFINE_CXLMI_TUNNEL_MLD()"""
    return CXLMI_TUNNEL_INITIALIZER((CXLMI_TUNNEL_HOP_LD, ld))


def DEFINE_CXLMI_TUNNEL_SWITCH(port):
    """Through switch port @port: DEFINE_CXLMI_TUNNEL_SWITCH()"""
    return CXLMI_TUNNEL_INITIALIZER((CXLMI_TUNNEL_HOP_PORT, port))


def DEFINE_CXLMI_TUNNEL_SWITCH_MLD(port, ld):
    """Through switch port @port, to LD @ld of the MLD there:
    DEFINE_CXLMI_TUNNEL_SWITCH_MLD()"""
    return CXLMI_TUNNEL_INITIALIZER((CXLMI_TUNNEL_HOP_PORT, port),
                                    (CXLMI_TUNNEL_HOP_LD, ld))


def DEFINE_CXLMI_TUNNEL_MHD():
    """To the LD Pool CCI of an MHD: DEFINE_CXLMI_TUNNEL_MHD()"""
    return CXLMI_TUNNEL_INITIALIZER((CXLMI_TUNNEL_HOP_LD_POOL, 0))


# The compound literals of C, which the C++ API does not have
def CXLMI_TUNNEL_MLD(ld):
    return DEFINE_CXLMI_TUNNEL_MLD(ld)


def CXLMI_TUNNEL_SWITCH(port):
    return DEFINE_CXLMI_TUNNEL_SWITCH(port)


def CXLMI_TUNNEL_SWITCH_MLD(port, ld):
    return DEFINE_CXLMI_TUNNEL_SWITCH_MLD(port, ld)


def _cxlmi_deref(p):
    return p.contents if isinstance(p, ctypes._Pointer) else p


def CXLMI_GAM_BUFFER_INDEX(v):
    """The Head (Get) or Tail (Set) index of a GAM Buffer value"""
    return (v >> CXLMI_GAM_BUFFER_INDEX_SHIFT) & 0xff


def CXLMI_CXLIO_FIELDS_GET(f):
    """The 3-byte, little-endian fields of a CXL.io request"""
    return f[0] | f[1] << 8 | f[2] << 16


def CXLMI_CXLIO_FIELDS_SET(f, v):
    """Set the 3-byte fields @f of a CXL.io request to @v, of which, as in
    C, the low 24 bits of its 32"""
    v &= 0xffffffff
    f[0] = v & 0xff
    f[1] = (v >> 8) & 0xff
    f[2] = (v >> 16) & 0xff


def CXLMI_VPPB_BOUND_PID(vppb):
    """The PID a vPPB is bound to: a struct, or a pointer to one, with
    bound_port_id and bound_ld_id"""
    vppb = _cxlmi_deref(vppb)
    return (vppb.bound_port_id | (vppb.bound_ld_id & 0x0f) << 8) & 0xffff


def CXLMI_VCS_INFO_NUM_ENTRIES(block, vppb_list_limit):
    """The vPPB entries a VCS information block holds: a struct, or a
    pointer to one, as cxlmi_fmapi_vcs_info_block() returns"""
    return min(_cxlmi_deref(block).num_vppbs, vppb_list_limit)


def CXLMI_GAE_PROXY_THREAD(pid, csn):
    """A Proxy Thread Handle, of a PID and a Command Sequence Number"""
    return ((pid & 0x0fff) | ((csn & CXLMI_GAE_PROXY_CSN_MASK) << 12)) \
        & 0xffff


def __getattr__(name):
    """The macros that give a new object at each use, as in C: an array
    initializer, a UUID, gives a new ctypes.c_ubyte array, and
    CXLMI_TUNNEL_MHD a new tunnel path"""
    if name in _CXLMI_ARRAY_MACROS:
        b = _CXLMI_ARRAY_MACROS[name]
        return (ctypes.c_ubyte * len(b))(*b)
    if name == 'CXLMI_TUNNEL_MHD':
        return DEFINE_CXLMI_TUNNEL_MHD()
    raise AttributeError(f'module {__name__!r} has no attribute {name!r}')


def __dir__():
    return sorted(set(globals()) | set(_CXLMI_ARRAY_MACROS) |
                  {'CXLMI_TUNNEL_MHD'})


__all__ += list(_CXLMI_ARRAY_MACROS) + [
    'CXLMI_TUNNEL_MHD',
    'cxlmi_for_each_endpoint', 'cxlmi_for_each_endpoint_safe',
    'CXLMI_TUNNEL_INITIALIZER', 'DEFINE_CXLMI_TUNNEL',
    'DEFINE_CXLMI_TUNNEL_MLD', 'DEFINE_CXLMI_TUNNEL_SWITCH',
    'DEFINE_CXLMI_TUNNEL_SWITCH_MLD', 'DEFINE_CXLMI_TUNNEL_MHD',
    'CXLMI_TUNNEL_MLD', 'CXLMI_TUNNEL_SWITCH', 'CXLMI_TUNNEL_SWITCH_MLD',
    'CXLMI_GAM_BUFFER_INDEX', 'CXLMI_CXLIO_FIELDS_GET',
    'CXLMI_CXLIO_FIELDS_SET', 'CXLMI_VPPB_BOUND_PID',
    'CXLMI_VCS_INFO_NUM_ENTRIES', 'CXLMI_GAE_PROXY_THREAD',
]


def _array_parameters_are_pointers():
    """A parameter declared as an array is a pointer in C: it takes NULL,
    and an array of any length. clang2py gives it the array type, which
    takes neither."""
    for name in __all__:
        f = globals().get(name)
        # the functions of the library, not the types of its callbacks
        if not isinstance(f, ctypes._CFuncPtr) or not f.argtypes:
            continue
        f.argtypes = [ctypes.POINTER(t._type_)
                      if isinstance(t, type) and issubclass(t, ctypes.Array)
                      else t for t in f.argtypes]


_array_parameters_are_pointers()
del _array_parameters_are_pointers
