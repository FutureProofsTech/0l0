#include <stdbool.h>
bool check_b_commit(bool ok) { return ok; }
bool check_amount(bool ok) { return ok; }
bool check_quadratic(bool ok) { return ok; }
bool accept(bool ok) { return ok; }
bool verify_range(bool ok) {
    if (!check_b_commit(ok)) return false;
    if (!accept(ok)) return false;
    return check_amount(ok) && check_quadratic(ok);
}
int main(void) { return verify_range(true) ? 0 : 1; }
