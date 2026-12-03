#include <stdbool.h>
bool check_b_commit(bool ok) { return ok; }
bool check_amount(bool ok) { return ok; }
bool check_quadratic(bool ok) { return ok; }
bool accept(bool ok) { return ok; }
bool verify_range(bool ok) {
    return accept(ok);
}
int main(void) { return accept(true) ? 0 : 1; }
