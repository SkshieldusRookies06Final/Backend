package soc.report.controller;

import org.springframework.http.HttpStatus;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestHeader;
import org.springframework.web.bind.annotation.ResponseStatus;
import org.springframework.web.bind.annotation.RestController;

import soc.report.dto.GroundTruthRequest;
import soc.report.dto.GroundTruthResponse;
import soc.report.repository.GroundTruthRepository;

/** 게이트웨이가 /api를 떼고 보내므로 경로는 /ground-truth다. */
@RestController
public class GroundTruthController {

    private final GroundTruthRepository repository;

    public GroundTruthController(GroundTruthRepository repository) {
        this.repository = repository;
    }

    /** 적은 사람은 게이트웨이가 붙인 X-User-Id다. 토큰을 다시 풀지 않는다. */
    @PostMapping("/ground-truth")
    @ResponseStatus(HttpStatus.CREATED)
    GroundTruthResponse add(@RequestHeader("X-User-Id") String userId, @RequestBody GroundTruthRequest body) {
        return repository.insert(body, userId);
    }
}