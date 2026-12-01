package com.bank.controller;

import com.bank.config.TokenAuthFilter;
import com.bank.exception.BankException;
import com.bank.model.AuditLog;
import com.bank.model.Role;
import com.bank.model.User;
import com.bank.service.AuditService;
import com.bank.service.AuthService;
import com.bank.service.BankService;
import jakarta.servlet.http.HttpServletRequest;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

import java.math.BigDecimal;
import java.sql.SQLException;
import java.util.List;
import java.util.Map;

/**
 * Administrator-only REST endpoints for audit logs, user unlocking, and monthly interest/fees batch.
 */
@RestController
@RequestMapping("/api/admin")
public class AdminController {

    private final AuditService auditService;
    private final AuthService authService;
    private final BankService bankService;

    /**
     * Constructs an AdminController.
     *
     * @param auditService audit service
     * @param authService  auth service
     * @param bankService  bank service
     */
    public AdminController(AuditService auditService,
                           AuthService authService,
                           BankService bankService) {
        this.auditService = auditService;
        this.authService = authService;
        this.bankService = bankService;
    }

    /**
     * Returns all audit log entries ordered newest first.
     *
     * @param httpReq HTTP request
     * @return audit log list
     * @throws BankException on database failure
     */
    @GetMapping("/audit-log")
    public ResponseEntity<List<AuditLog>> getAuditLog(HttpServletRequest httpReq) throws BankException {
        requireAdmin(httpReq);
        try {
            return ResponseEntity.ok(auditService.getAllLogs());
        } catch (SQLException ex) {
            throw new BankException("Failed to fetch audit logs", ex);
        }
    }

    /**
     * Unlocks a locked user account and resets its failed attempt counter.
     *
     * @param username target username
     * @param httpReq  HTTP request
     * @return confirmation JSON map
     * @throws BankException if user not found or DB error
     */
    @PostMapping("/users/{username}/unlock")
    public ResponseEntity<Map<String, String>> unlockUser(@PathVariable String username,
                                                          HttpServletRequest httpReq) throws BankException {
        User admin = requireAdmin(httpReq);
        authService.unlockUser(username, admin.getUsername());
        return ResponseEntity.ok(Map.of("message", "User '" + username + "' unlocked"));
    }

    /**
     * Applies monthly interest (Savings) and excess-withdrawal fees (Checking) across all accounts.
     *
     * @param httpReq HTTP request
     * @return map of account numbers to applied adjustments
     * @throws BankException on DB error
     */
    @PostMapping("/interest")
    public ResponseEntity<Map<String, Object>> applyMonthlyInterest(HttpServletRequest httpReq) throws BankException {
        User admin = requireAdmin(httpReq);
        Map<String, BigDecimal> adjustments = bankService.applyMonthlyInterestAndFees(admin.getUsername());
        return ResponseEntity.ok(Map.of(
                "processedAccounts", adjustments.size(),
                "adjustments", adjustments));
    }

    private User requireAdmin(HttpServletRequest request) {
        User user = (User) request.getAttribute(TokenAuthFilter.AUTH_USER_ATTR);
        if (user == null || user.getRole() != Role.ADMIN) {
            throw new SecurityException("Administrator privileges required");
        }
        return user;
    }
}
