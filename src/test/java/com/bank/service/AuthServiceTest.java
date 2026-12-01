package com.bank.service;

import com.bank.dao.CustomerDAO;
import com.bank.dao.DBConnection;
import com.bank.dao.UserDAO;
import com.bank.exception.AccountLockedException;
import com.bank.exception.AuthenticationException;
import com.bank.model.Customer;
import com.bank.model.Role;
import com.bank.model.SavingsAccount;
import com.bank.model.User;
import com.bank.security.PasswordUtil;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;

import java.math.BigDecimal;
import java.sql.Connection;
import java.util.Optional;

import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.ArgumentMatchers.*;
import static org.mockito.Mockito.*;

@ExtendWith(MockitoExtension.class)
class AuthServiceTest {

    @Mock
    private DBConnection dbConnection;
    @Mock
    private UserDAO userDAO;
    @Mock
    private CustomerDAO customerDAO;
    @Mock
    private AuditService auditService;
    @Mock
    private Connection connection;

    private AuthService authService;

    @BeforeEach
    void setUp() throws Exception {
        lenient().when(dbConnection.getConnection()).thenReturn(connection);
        lenient().when(connection.getAutoCommit()).thenReturn(true);
        authService = new AuthService(dbConnection, userDAO, customerDAO, auditService);
    }

    @Test
    void registerCustomerHashesPasswordAndCreatesCustomer() throws Exception {
        when(userDAO.findByUsername(connection, "alice")).thenReturn(Optional.empty());
        when(customerDAO.insert(eq(connection), any(Customer.class))).thenAnswer(inv -> {
            Customer c = inv.getArgument(1);
            c.setId(7);
            return c;
        });

        User created = authService.registerCustomer("alice", "Secret@123", "Alice", "01012345678");

        assertEquals("alice", created.getUsername());
        assertEquals(Role.CUSTOMER, created.getRole());
        assertEquals(7, created.getCustomerId());
        assertNotEquals("Secret@123", created.getPasswordHash());
        assertTrue(PasswordUtil.verify("Secret@123", created.getPasswordHash()));
        verify(connection).commit();
    }

    @Test
    void loginLocksAccountAfterThreeFailedAttemptsAndAdminCanUnlock() throws Exception {
        User user = new User(1, "bob", PasswordUtil.hash("Correct@1"), Role.CUSTOMER, 0, false, 10);
        when(userDAO.findByUsername("bob")).thenReturn(Optional.of(user));

        assertThrows(AuthenticationException.class, () -> authService.login("bob", "wrong1"));
        assertEquals(1, user.getFailedAttempts());
        assertFalse(user.isLocked());

        assertThrows(AuthenticationException.class, () -> authService.login("bob", "wrong2"));
        assertEquals(2, user.getFailedAttempts());
        assertFalse(user.isLocked());

        assertThrows(AccountLockedException.class, () -> authService.login("bob", "wrong3"));
        assertEquals(3, user.getFailedAttempts());
        assertTrue(user.isLocked());

        // Even correct password is blocked while locked
        assertThrows(AccountLockedException.class, () -> authService.login("bob", "Correct@1"));

        // Admin unlocks user
        authService.unlockUser("bob", "admin");
        assertFalse(user.isLocked());
        assertEquals(0, user.getFailedAttempts());

        User loggedIn = authService.login("bob", "Correct@1");
        assertEquals("bob", loggedIn.getUsername());
    }

    @Test
    void sessionLifecycleAndOwnershipVerificationWork() {
        User customerUser = new User(2, "carol", "hash", Role.CUSTOMER, 0, false, 15);
        User adminUser = new User(1, "admin", "hash", Role.ADMIN, 0, false, null);

        String token = authService.createSession(customerUser);
        assertTrue(authService.validateSession(token).isPresent());

        SavingsAccount ownAccount = new SavingsAccount("ACC1", BigDecimal.TEN, new Customer(15, "Carol", "010"));
        SavingsAccount otherAccount = new SavingsAccount("ACC2", BigDecimal.TEN, new Customer(99, "Other", "011"));

        assertDoesNotThrow(() -> authService.verifyAccountOwnership(customerUser, ownAccount));
        assertThrows(SecurityException.class, () -> authService.verifyAccountOwnership(customerUser, otherAccount));
        assertDoesNotThrow(() -> authService.verifyAccountOwnership(adminUser, otherAccount));

        authService.logout(token);
        assertTrue(authService.validateSession(token).isEmpty());
    }
}
