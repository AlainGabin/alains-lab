function canAccessEmployee(user, employeeId) {
    if (!user){
        return false;
    }
    if (user.role === "admin") {
        return true;

    }
    return user.id === employeeId;

}

module.exports = canAccessEmployee;
