/* Path-A range verifier call-order model for AORAI.
 * The three checks must all run before accept(); AORAI generates the
 * monitor annotations and WP discharges them. */
#include <stdbool.h>

bool check_b_commit(bool ok) { return ok; }
bool check_amount(bool ok) { return ok; }
bool check_quadratic(bool ok) { return ok; }
bool accept(bool ok) { return ok; }

bool verify_range(bool ok) {
    if (!check_b_commit(ok)) return false;
    if (!check_amount(ok)) return false;
    if (!check_quadratic(ok)) return false;
    return accept(ok);
}

int main(void) { return verify_range(true) ? 0 : 1; }
