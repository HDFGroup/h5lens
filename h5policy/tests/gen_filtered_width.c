/* Writer for the filtered-chunk-size-width fixtures (issue #120).
 * usage: gen_filtered_width OUT.h5 FILTERED(0|1) INDEX(fa|ea|bt2) LIBVER(v110|latest)
 * O=4, L=8 so the two widths are distinguishable.  2x3 int32 chunks; shuffle
 * is the only filter.  The index is picked by the maxima, as libhdf5 does. */
#include <hdf5.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

int main(int argc, char **argv)
{
    if (argc != 5) return 2;
    int filtered = atoi(argv[2]);
    hsize_t dims[2] = {4, 6}, chunk[2] = {2, 3}, max[2];
    if (!strcmp(argv[3], "fa")) { max[0] = 4; max[1] = 6; }
    else if (!strcmp(argv[3], "ea")) { max[0] = H5S_UNLIMITED; max[1] = 6; }
    else if (!strcmp(argv[3], "bt2")) { max[0] = max[1] = H5S_UNLIMITED; }
    else return 2;
    hid_t fcpl = H5Pcreate(H5P_FILE_CREATE);
    H5Pset_sizes(fcpl, 4, 8);
    hid_t fapl = H5Pcreate(H5P_FILE_ACCESS);
    H5Pset_libver_bounds(fapl, !strcmp(argv[4], "v110") ? H5F_LIBVER_V110 : H5F_LIBVER_LATEST,
                         H5F_LIBVER_LATEST);
    hid_t f = H5Fcreate(argv[1], H5F_ACC_TRUNC, fcpl, fapl);
    hid_t sp = H5Screate_simple(2, dims, max);
    hid_t dcpl = H5Pcreate(H5P_DATASET_CREATE);
    H5Pset_chunk(dcpl, 2, chunk);
    if (filtered) H5Pset_shuffle(dcpl);
    hid_t d = H5Dcreate2(f, "d", H5T_STD_I32LE, sp, H5P_DEFAULT, dcpl, H5P_DEFAULT);
    int buf[24];
    for (int i = 0; i < 24; i++) buf[i] = i * 1000 + 7;
    herr_t r = H5Dwrite(d, H5T_NATIVE_INT, H5S_ALL, H5S_ALL, H5P_DEFAULT, buf);
    H5Dclose(d); H5Sclose(sp); H5Pclose(dcpl); H5Fclose(f);
    return r < 0;
}
