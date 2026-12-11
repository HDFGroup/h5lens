/* Optional fixture generator for the v2 B-tree geometry regression. Build
 * against the headers and library of the same HDF5 developer build as the
 * upstream test/btree2.c (including its private B-tree test class). */
#include "H5private.h"
#define H5B2_FRIEND
#define H5B2_TESTING
#include "H5B2pkg.h"
#include "H5ACprivate.h"
#include "H5CXprivate.h"
#include "H5VLprivate.h"

int main(void)
{
    H5CX_node_t ctx = {{0}, NULL};
    hid_t id = H5Fcreate("geometry.h5", H5F_ACC_EXCL, H5P_DEFAULT, H5P_DEFAULT);
    if (id < 0 || H5CX_push(&ctx) < 0) return 1;
    H5F_t *f = H5VL_object(id);
    if (!f || H5AC_ignore_tags(f) < 0) return 1;
    const unsigned sizes[] = {2064, 128, 128};
    const unsigned counts[] = {32, 170, 0};
    for (unsigned i = 0; i < 3; ++i) {
        H5B2_create_t p = {.cls = H5B2_TEST, .node_size = sizes[i], .rrec_size = 8,
                           .split_percent = i ? 65 : 10, .merge_percent = i ? 20 : 4};
        H5B2_t *tree = H5B2_create(f, &p, f);
        haddr_t addr;
        if (!tree || H5B2_get_addr(tree, &addr) < 0) return 1;
        for (hsize_t key = 0; key < counts[i]; ++key)
            if (H5B2_insert(tree, &key) < 0) return 1;
        printf("%u: header %llu\n", i, (unsigned long long)addr);
        if (H5B2_close(tree) < 0) return 1;
    }
    if (H5CX_pop(false) < 0 || H5Fclose(id) < 0) return 1;
    return 0;
}
