"""Conservative comparison of code bytes before/after platform signing.

This does not verify a signature. It refuses every change outside recognized
signature storage and the associated size/checksum fields. Unsupported layouts fail.
"""
import hashlib
import struct

def _u(data,offset,fmt):
    if offset<0 or offset+struct.calcsize(fmt)>len(data):raise ValueError('Truncated executable')
    return struct.unpack_from(fmt,data,offset)

def _pe(data):
    if data[:2]!=b'MZ':raise ValueError('Not PE')
    pe,=_u(data,60,'<I')
    if data[pe:pe+4]!=b'PE\0\0':raise ValueError('Invalid PE signature')
    opt=pe+24; magic,=_u(data,opt,'<H');size,=_u(data,pe+20,'<H')
    directory=opt+(112 if magic==0x20b else 96 if magic==0x10b else -10000)
    if directory<opt or size<directory-opt+40 or opt+size>len(data):raise ValueError('Unsupported PE optional header')
    count,=_u(data,directory-4,'<I')
    if count<5:raise ValueError('PE lacks certificate-directory storage')
    security=directory+32;offset,length=_u(data,security,'<II')
    out=bytearray(data)
    out[opt+64:opt+68]=b'\0'*4;out[security:security+8]=b'\0'*8
    if bool(offset)!=bool(length):raise ValueError('Invalid PE certificate bounds')
    if offset:
        if offset%8 or offset<opt+size or offset+length!=len(data):raise ValueError('Only terminal PE certificate tables are supported')
        cursor=offset
        while cursor<offset+length:
            n,revision,kind=_u(data,cursor,'<IHH')
            if n<8 or revision!=0x200 or kind!=2 or cursor+n>offset+length:raise ValueError('Invalid PE certificate table')
            end=cursor+n;cursor=(end+7)&~7
            if cursor>offset+length or any(data[end:cursor]):raise ValueError('Invalid PE certificate padding')
        del out[offset:]
    # Only file-alignment zeros immediately before a certificate can differ.
    if offset:
        for _ in range(7):
            if out and out[-1]==0:out.pop()
            else:break
    return bytes(out)

def _mach(data):
    if data[:4]!=b'\xcf\xfa\xed\xfe':raise ValueError('Unsupported Mach-O layout')
    ncmds,sizeofcmds=_u(data,16,'<II')
    if ncmds>4096 or 32+sizeofcmds>len(data):raise ValueError('Invalid Mach-O load commands')
    out=bytearray(data);cursor=32;signature=None;linkedit=None
    for _ in range(ncmds):
        cmd,size=_u(data,cursor,'<II')
        if size<8 or cursor+size>32+sizeofcmds:raise ValueError('Invalid Mach-O command size')
        if cmd==0x1d:
            if size!=16 or signature is not None:raise ValueError('Ambiguous Mach-O signature command')
            offset,length=_u(data,cursor+8,'<II');signature=(offset,length)
            out[cursor+12:cursor+16]=b'\0'*4
        if cmd==0x19 and data[cursor+8:cursor+24].rstrip(b'\0')==b'__LINKEDIT':
            if size<72 or linkedit is not None:raise ValueError('Invalid LINKEDIT segment')
            vmsize,=_u(data,cursor+32,'<Q')
            fileoff,filesize=_u(data,cursor+40,'<QQ');linkedit=(fileoff,filesize)
            if vmsize not in (filesize,(filesize+4095)&~4095,(filesize+16383)&~16383):raise ValueError('Unexpected LINKEDIT virtual size')
            out[cursor+32:cursor+40]=b'\0'*8;out[cursor+48:cursor+56]=b'\0'*8
        cursor+=size
    if cursor!=32+sizeofcmds or signature is None or linkedit is None:raise ValueError('Mach-O requires existing signature and LINKEDIT storage')
    offset,length=signature;fileoff,filesize=linkedit
    if offset<cursor or length<=0 or offset+length!=len(data) or fileoff>offset or fileoff+filesize!=len(data):raise ValueError('Only terminal Mach-O signatures are supported')
    return bytes(out[:offset])

def _normalized(data):
    if data[:2]==b'MZ':return ('PE',_pe(data))
    if data[:4]==b'\xcf\xfa\xed\xfe':return ('MachO',_mach(data))
    if data[:4]==b'\xca\xfe\xba\xbe':
        count,=_u(data,4,'>I')
        if not 1<=count<=8:raise ValueError('Invalid fat Mach-O architecture count')
        rows=[];bounds=[];cpus=set()
        for i in range(count):
            cpu,sub,offset,size,align=_u(data,8+20*i,'>IIIII')
            if (cpu,sub) in cpus or align>20 or offset%(1<<align) or offset<8+20*count or offset+size>len(data):raise ValueError('Invalid fat Mach-O slice')
            cpus.add((cpu,sub));bounds.append((offset,offset+size))
            if _u(data,offset+4,'<II')!=(cpu,sub):raise ValueError('Fat Mach-O CPU mismatch')
            rows.append((cpu,sub,_mach(data[offset:offset+size])))
        ordered=sorted(bounds)
        cursor=8+20*count
        for start,end in ordered:
            if start<cursor or any(data[cursor:start]):raise ValueError('Overlapping slices or nonzero fat padding')
            cursor=end
        if any(data[cursor:]):raise ValueError('Unexpected fat Mach-O trailing bytes')
        return ('FatMachO',tuple(sorted(rows)))
    raise ValueError('Unsupported signature transformation format')

def signature_only(before,after):
    a,b=_normalized(before),_normalized(after)
    if a==b:return True
    # An unsigned PE may gain up to seven zero alignment bytes before its certificate.
    if a[0]==b[0]=='PE':
        left,right=a[1],b[1]
        return left==right or (len(left)>len(right) and len(left)-len(right)<=7 and left.startswith(right) and not any(left[len(right):]))
    return False
