"""APFS B-trees: walk nodes, iterate entries in key order, resolve virtual child pointers.

Every node starts with `apfs_btree_node_phys`; the table of contents follows the header and its
offsets are relative to `btn_data` at 0x38. A root node carries `apfs_btree_info` in its last 40
bytes, which gives the fixed key/value sizes when the node has `BTNODE_FIXED_KV_SIZE`.

Child pointers in interior nodes are object ids. In a virtual tree they are resolved through the
volume object map at the tree's transaction id; in a physical tree (the object map itself, the
spaceman's trees) the pointer is the block address. `Tree` takes a `resolve` callback that does
whichever applies.

Nodes of a sealed volume (`BTNODE_HASHED`) store their interior child pointers relative to the
tree's root object id, so `root_oid` is added before resolving them.  Those nodes also usually
omit the object header (`BTNODE_NOHEADER`), so they carry no checksum.
"""
import struct

from . import structs

MAX_LEVEL = 16


class BTreeError(ValueError):
    pass


class Tree:
    """A B-tree view rooted at one object id or physical block.

    `read_block(paddr)` returns the raw block bytes. `resolve(oid, xid)` maps a virtual object id
    to a physical block (`None` for physical trees, where oid is already a block address).
    """

    def __init__(self, read_block, root_oid, xid=0, block_size=structs.BLOCK_SIZE,
                 resolve=None, info=None):
        self._read_block = read_block
        self.root_oid = root_oid
        self.xid = xid
        self.block_size = block_size
        self._resolve = resolve
        self._root_block = None
        self.info = info
        self._load_root()

    def _paddr(self, oid):
        if self._resolve is None:
            return oid
        paddr = self._resolve(oid, self.xid)
        if paddr is None:
            raise BTreeError("object %#x is not in the object map at xid %d" % (oid, self.xid))
        return paddr

    def _load_root(self):
        block = self._read_block(self._paddr(self.root_oid))
        if len(block) != self.block_size:
            raise BTreeError("short block at the root of the tree")
        if self.info is None:
            self.info = structs.parse_btree_info(block, self.block_size)
        self._root_block = block

    def root(self):
        return self._node(self._root_block)

    def _node(self, block):
        node = structs.BTreeNode(block, 0, self.block_size)
        if node.nkeys and node.level > MAX_LEVEL:
            raise BTreeError("B-tree node level %d is out of range" % node.level)
        key_size = val_size = None
        if node.fixed_kv:
            key_size = self.info['key_size']
            # Interior nodes always store an 8-byte child pointer, whatever the
            # leaf value size is (16 for omap records, 8 for free queues).
            val_size = self.info['val_size'] if node.is_leaf else 8
        spans = node.resolve_entries(key_size, val_size)
        node._entry_spans = spans
        node.entry_at = lambda i: (node.span_bytes(spans[i][0]), node.span_bytes(spans[i][1]))
        return node

    def iter_nodes(self):
        """Yield every node in key order, depth first."""
        stack = [self._node(self._root_block)]
        while stack:
            node = stack.pop()
            if node.is_leaf:
                yield node
                continue
            children = []
            for i in range(node.nkeys):
                vspan = node._entry_spans[i][1]
                if vspan is None:
                    continue
                child_oid = struct.unpack_from('<Q', node.span_bytes(vspan), 0)[0]
                if node.hashed:         # sealed trees: child oids are relative to the tree root
                    child_oid += self.root_oid
                block = self._read_block(self._paddr(child_oid))
                children.append(self._node(block))
            for child in reversed(children):
                stack.append(child)

    def entries(self):
        """Yield (key, value) pairs in ascending key order."""
        for node in self.iter_nodes():
            for i in range(node.nkeys):
                yield node.entry_at(i)

    def first(self):
        for pair in self.entries():
            return pair
        return None
